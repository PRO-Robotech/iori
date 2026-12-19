// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const databaseDeliveryValue = "synthetic-postgresql-dsn"

type databaseDeliveryPod struct {
	binding PodBinding
	auditID string
	request workloaddelivery.PrepareRequest
}

type databaseDeliveryAssertions struct {
	mu     sync.RWMutex
	claims map[string]nativeReviewClaims
}

func (a *databaseDeliveryAssertions) lookup(assertion string) (nativeReviewClaims, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	claim, found := a.claims[assertion]
	return claim, found
}

func (a *databaseDeliveryAssertions) freshFederation(t *testing.T, request workloaddelivery.PrepareRequest) workloaddelivery.PrepareRequest {
	t.Helper()
	claim, found := a.lookup(string(request.FederationAssertion))
	if !found {
		t.Fatal("the original Pod-bound federation assertion is unknown")
	}
	claim.JWTID = uuid.NewString()
	request.AttemptID = uuid.NewString()
	request.FederationAssertion = testReviewAssertion(t, claim)
	a.mu.Lock()
	a.claims[string(request.FederationAssertion)] = claim
	a.mu.Unlock()
	return request
}

type databaseGuardObservation struct{}

type databaseDeliveryAuthority struct{ dynamicPrepareTokenAuthority }

func (databaseDeliveryAuthority) Check(context.Context, access.Actor, string, string) (bool, error) {
	return false, ErrApprovalUnavailable
}

func TestDatabaseDeliveryForTwoPodsWithOneServiceAccount(t *testing.T) {
	fixture := newProvenanceFixture(t)
	ref := workloaddelivery.Reference{Path: "provider/db/data/orders/notes", Version: "1"}
	other := workloaddelivery.Reference{Path: "provider/db/data/orders/neighbor", Version: ref.Version}
	const fileName = "database-url.json"
	setDatabaseDeliveryPlan(t, fixture, ref, fileName)
	const physicalPath = "/v1/kv/data/orders/notes?version=1"
	address := fixture.key.Address
	physicalNamespace := databaseidentity.OpenBaoNamespace(fixture.key.InstallationID, address.AccountID, address.ProjectID,
		address.ApplicationID, address.EnvironmentID)
	pin := fixture.plan.Render[0].DatabaseBindingDigest
	var grantActive, revokeDuringGuard, revokeAfterRead, changeDuringChallenge, failObservationOnce atomic.Bool
	var revokeDuringRelease, failClosingApprovalOnce, failDataReadOnce atomic.Bool
	grantActive.Store(true)
	var vaultReads atomic.Int32
	var dataTokens sync.Map
	bao := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vaultReads.Add(1)
		_, dataToken := dataTokens.LoadAndDelete(r.Header.Get("X-Vault-Token"))
		if r.Method != http.MethodGet || r.URL.RequestURI() != physicalPath ||
			r.Header.Get(vaultpath.NamespaceHeader) != physicalNamespace || !dataToken ||
			r.Header.Get(vaultpath.TokenHeader) != "" || r.Header.Get("X-Vault-Inline-Auth-Path") != "" {
			t.Error("OpenBao did not receive the independently pinned child namespace, exact key version or data token")
			http.NotFound(w, r)
			return
		}
		if failDataReadOnce.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if revokeAfterRead.CompareAndSwap(true, false) {
			grantActive.Store(false)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"data":{"metadata":{"version":1,"destroyed":false,"deletion_time":""},"data":{"dsn":%q,"ca":"unselected"}}}`, databaseDeliveryValue)
	}))
	t.Cleanup(bao.Close)
	primary := vaultkv.Endpoint{Origin: bao.URL, KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth}
	endpoint := primary
	endpoint.KVMount = "provider/db"
	const serviceAccount, clientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
	const audience = "urn:vault:workload"
	fixture.target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
		ClusterId: fixture.plan.ClusterID, ServiceAccountId: serviceAccount, ClientId: clientID,
		Audience: audience, ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
	}
	actor := access.Actor{SubjectID: "service_account:" + serviceAccount, ClientID: clientID,
		AccountID: fixture.key.Address.AccountID, ExpiresAt: time.Now().Add(time.Minute)}
	authority := dynamicPrepareTokenAuthority{deliveryTestAuthority{actor: actor, revoked: new(atomic.Bool)}, audience}
	observations := make(chan bool, 20)
	projection := workloadProjectionSourceFunc(func(ctx context.Context, query WorkloadProjectionQuery) (*WorkloadProjection, error) {
		if query.Vault != primary || query.ServiceAccountID != serviceAccount || query.ClientID != clientID ||
			query.Scope.ApplicationID != fixture.key.Address.ApplicationID || query.Scope.EnvironmentID != fixture.key.Address.EnvironmentID ||
			query.Scope.ServiceAccountUID != fixture.serviceAccountUID || query.Scope.Revision != "11" || query.ACLDigest != fixture.plan.ACLDigest {
			t.Error("the workload changed its shared ServiceAccount, plan or environment in the ACL check")
			return nil, ErrApprovalUnavailable
		}
		allowed := grantActive.Load()
		if ctx.Value(databaseGuardObservation{}) != nil {
			observations <- allowed
			if failObservationOnce.CompareAndSwap(true, false) {
				return nil, ErrApprovalUnavailable
			}
			if revokeDuringGuard.CompareAndSwap(true, false) {
				grantActive.Store(false)
			}
		}
		stage, _ := ctx.Value(prepareApprovalKey{}).(prepareStage)
		if stage == prepareStageClosingApproval && failClosingApprovalOnce.CompareAndSwap(true, false) {
			return nil, ErrApprovalUnavailable
		}
		if stage == prepareStageReleaseApproval && revokeDuringRelease.CompareAndSwap(true, false) {
			authority.revoked.Store(true)
		}
		if !allowed {
			return nil, nil
		}
		return &WorkloadProjection{Query: query, Expected: fixture.projection, Applied: fixture.projection}, nil
	})
	observer, pods, claims := newDatabaseDeliveryObserver(t, fixture, primary, serviceAccount, clientID, projection)
	t.Cleanup(observer.CloseIdleConnections)
	var reviews, exchanges, replays atomic.Int32
	reviewer := newDatabaseDeliveryTokenReviewer(t, claims, &reviews)
	var usedAssertions sync.Map
	bothReplicasExchanging := make(chan struct{})
	var initialExchanges atomic.Int32
	oauth := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != tokenEndpoint || r.ParseForm() != nil ||
			r.Form.Get("grant_type") != tokenpolicy.GrantTypeJWTBearer || r.Form.Get("audience") != authority.Audience() {
			t.Error("the OAuth exchange received an unexpected grant or resource audience")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assertion := r.Form.Get("assertion")
		claim, found := claims.lookup(assertion)
		if !found || !soleReviewValue(claim.Audiences, authority.Issuer()) {
			t.Error("the OAuth exchange received an assertion outside the two reviewed Pods")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, replay := usedAssertions.LoadOrStore(claim.JWTID, struct{}{}); replay {
			replays.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if assertion == string(pods[0].request.FederationAssertion) || assertion == string(pods[1].request.FederationAssertion) {
			if initialExchanges.Add(1) == int32(len(pods)) {
				close(bothReplicasExchanging)
			}
			select {
			case <-bothReplicasExchanging:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":30,"scope":""}`, deliveryBearer)
	}))
	t.Cleanup(oauth.Close)
	token, err := NewTokenClient(TokenConfig{Origin: oauth.URL, Audience: audience, RootCAs: databaseDeliveryRoots(oauth), Timeout: 3 * time.Second}, authority)
	if err != nil {
		t.Fatal(err)
	}
	proofs := make(chan workloadgrant.Request, 10)
	var permits atomic.Int32
	authorize := func(_ context.Context, approval workloadgrant.Approval, gotRef workloaddelivery.Reference, keys, pins []string) (vaultpath.DatabaseReadPermit, error) {
		permits.Add(1)
		if approval.Scope.AccountID != address.AccountID || approval.Scope.ProjectID != address.ProjectID ||
			approval.Scope.ApplicationID != address.ApplicationID || approval.Scope.EnvironmentID != address.EnvironmentID ||
			approval.ServiceAccountID != serviceAccount || approval.ClientID != clientID || gotRef != ref ||
			!slices.Equal(keys, []string{"dsn"}) || !slices.Equal(pins, []string{pin}) {
			t.Error("closing proof did not select the same exact database binding and enrolled principal")
			return vaultpath.DatabaseReadPermit{}, ErrApprovalDenied
		}
		if changeDuringChallenge.CompareAndSwap(true, false) {
			return vaultpath.DatabaseReadPermit{}, ErrApprovalDenied
		}
		return vaultpath.DatabaseReadPermit{ValidUntil: time.Now().Add(time.Second), Read: func(ctx context.Context) ([]string, error) {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, bao.URL+physicalPath, nil)
			if err != nil {
				return nil, err
			}
			request.Header.Set(vaultpath.NamespaceHeader, physicalNamespace)
			dataToken := uuid.NewString()
			dataTokens.Store(dataToken, struct{}{})
			defer dataTokens.Delete(dataToken)
			request.Header.Set("X-Vault-Token", dataToken)
			response, err := bao.Client().Do(request)
			if err != nil {
				return nil, err
			}
			defer response.Body.Close()
			raw, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK {
				return nil, ErrApprovalUnavailable
			}
			selected, err := vaultkv.DecodeWorkloadValues(raw, ref.Version, keys)
			if err != nil {
				return nil, err
			}
			return []string{selected["dsn"]}, nil
		}}, nil
	}
	route, attempts := newDatabaseDeliveryGuard(t, fixture, endpoint, observer, authority, databaseDeliveryRoots(bao), proofs, authorize)
	handler, err := NewDynamicPrepareHandler(DynamicPrepareConfig{
		InstallationID: fixture.key.InstallationID, ClusterID: fixture.plan.ClusterID,
		ProfileTokenAudience: fixture.plan.DirectDelivery.SubjectTokenAudience, FederationTokenAudience: authority.Issuer(),
		Reviewer: reviewer, Routes: []ProtectedReadRoute{route},
		Resolve: func(_ context.Context, pod PodBinding, query ApprovalQuery) (ResolvedDeploymentDelivery, error) {
			for _, placed := range pods {
				if pod == placed.binding && query == placed.request.Pod {
					return ResolvedDeploymentDelivery{Observer: observer, Token: token}, nil
				}
			}
			t.Error("scope resolution accepted a Pod outside the two approved replicas")
			return ResolvedDeploymentDelivery{}, ErrApprovalDenied
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	duplicate := pods[0].request
	duplicate.AttemptID = uuid.NewString()
	concurrentRequests := []workloaddelivery.PrepareRequest{pods[0].request, pods[1].request, duplicate}
	responses := make([]*databasePrepareRecorder, len(concurrentRequests))
	encoded := make([][]byte, len(concurrentRequests))
	for i, request := range concurrentRequests {
		encoded[i], err = workloaddelivery.EncodePrepare(request)
		if err != nil {
			t.Fatal(err)
		}
	}
	var concurrent sync.WaitGroup
	for i, body := range encoded {
		concurrent.Go(func() { responses[i] = serveDatabasePrepare(t.Context(), handler, body) })
	}
	concurrent.Wait()
	var rejected int
	for i, response := range responses {
		if i != 1 && response.Code == http.StatusForbidden {
			assertDatabaseValueWithheld(t, response.ResponseRecorder, http.StatusForbidden)
			rejected++
			continue
		}
		assertDatabasePrepareDeadline(t, response)
		request := concurrentRequests[i]
		var reply workloaddelivery.PrepareResponse
		if response.Code != http.StatusOK || !jwsv1.DecodeCanonical(response.Body.Bytes(), &reply) ||
			reply.Pod != request.Pod || reply.AttemptID != request.AttemptID ||
			!slices.Equal(reply.Values, []workloaddelivery.PreparedValue{{FileName: fileName, Version: ref.Version, Value: databaseDeliveryValue}}) {
			t.Fatalf("request %d did not receive its exact database value, HTTP %d", i+1, response.Code)
		}
	}
	byPod := make(map[string]workloadgrant.Request, len(pods))
	for range pods {
		proof := receiveDatabaseProof(t, proofs)
		byPod[proof.Approval.Query.PodUID] = proof
	}
	for _, pod := range pods {
		proof := byPod[pod.binding.PodUID]
		if proof.Approval.Query != pod.request.Pod || proof.Approval.AuditID != pod.auditID || proof.Reference != ref ||
			proof.Approval.ServiceAccountID != serviceAccount || proof.Approval.ClientID != clientID ||
			proof.Approval.Scope.ServiceAccountUID != pod.binding.ServiceAccountUID || !slices.Equal(proof.Keys, []string{"dsn"}) ||
			!slices.Equal(proof.DatabaseBindingDigests, []string{pin}) {
			t.Fatal("database proof changed the Pod evidence, shared principal or exact database coordinates")
		}
	}
	first, last := byPod[pods[0].binding.PodUID], byPod[pods[1].binding.PodUID]
	if first.Approval.Query.PodUID == last.Approval.Query.PodUID || first.Approval.AuditID == last.Approval.AuditID ||
		first.AttemptID == last.AttemptID || first.Approval.Scope != last.Approval.Scope ||
		first.Approval.Projection != last.Approval.Projection || first.Approval.RootControllerUID != last.Approval.RootControllerUID ||
		reviews.Load() != 6 || exchanges.Load() != 3 || replays.Load() != 1 || rejected != 1 || len(proofs) != 0 ||
		vaultReads.Load() != 2 || attempts.count() != 2 || permits.Load() != 2 {
		t.Fatal("the replicas did not use independent proofs and one shared enrollment and projection")
	}
	for range 4 {
		if allowed := receiveDatabaseObservation(t, observations); !allowed {
			t.Fatal("the installed database projection denied an approved replica")
		}
	}

	t.Run("foreign UID with the original Pod name", func(t *testing.T) {
		wrong := pods[0].request
		wrong.Pod.PodUID = pods[1].binding.PodUID
		response := databaseDeliveryPrepare(t, handler, wrong)
		assertDatabaseValueWithheld(t, response, http.StatusForbidden)
		if reviews.Load() != 6 || exchanges.Load() != 3 || len(proofs) != 0 || vaultReads.Load() != 2 {
			t.Fatal("a foreign Pod UID advanced beyond the projected assertion locator")
		}
	})
	t.Run("other Pod federation assertion under the same ServiceAccount", func(t *testing.T) {
		mixed := pods[0].request
		mixed.FederationAssertion = pods[1].request.FederationAssertion
		response := databaseDeliveryPrepare(t, handler, mixed)
		assertDatabaseValueWithheld(t, response, http.StatusForbidden)
		if reviews.Load() != 8 || exchanges.Load() != 3 || len(proofs) != 0 || vaultReads.Load() != 2 {
			t.Fatal("mixed Pod assertions advanced beyond the TokenReview boundary")
		}
	})
	deniedByPlan := func(t *testing.T, request workloadgrant.Request, attemptID string) {
		t.Helper()
		now := time.Now().Truncate(time.Millisecond)
		request.AttemptID, request.StartedAt, request.Deadline = attemptID, now, now.Add(2*time.Second)
		proof, err := route.Signer.SignObservation(now, request)
		if err != nil {
			t.Fatal(err)
		}
		values, err := route.Client.DispatchNativeWorkload(t.Context(), request, proof, []byte(deliveryBearer), route.Signer)
		if err == nil || values != nil || vaultReads.Load() != 2 || attempts.count() != 2 {
			t.Fatal("the Guard used a proof without the exact Pod evidence and sealed database reference")
		}
		select {
		case observed := <-proofs:
			if observed.Reference != request.Reference || observed.Approval != request.Approval {
				t.Fatal("the mismatched proof did not reach the Guard's exact-plan check")
			}
		default:
			t.Fatal("the signed mismatch did not reach the Guard")
		}
		if !receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) {
			t.Fatal("the mismatch should be denied with the shared grant still active")
		}
	}
	t.Run("signed proof reusing the other Pod CREATE evidence", func(t *testing.T) {
		request := last
		request.Approval.AuditID = first.Approval.AuditID
		deniedByPlan(t, request, brokerUID("e"))
	})
	t.Run("signed proof for a neighboring source", func(t *testing.T) {
		request := last
		request.Reference = other
		deniedByPlan(t, request, brokerUID("0"))
	})
	t.Run("signed proof with a different approved pin", func(t *testing.T) {
		request := last
		request.DatabaseBindingDigests = []string{provenanceDigest("8")}
		deniedByPlan(t, request, brokerUID("3"))
	})
	for _, test := range []struct {
		name string
		pins []string
	}{
		{name: "missing opening claim"},
		{name: "substituted pin in challenge", pins: []string{provenanceDigest("8")}},
		{name: "missing claim in challenge", pins: []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opening := last
			now := time.Now().Truncate(time.Millisecond)
			opening.AttemptID, opening.StartedAt, opening.Deadline = brokerUID("0"), now, now.Add(2*time.Second)
			if test.pins == nil {
				opening.DatabaseBindingDigests = nil
			}
			proof, err := route.Signer.SignObservation(now, opening)
			if err != nil {
				t.Fatal(err)
			}
			operation := opening
			operation.DatabaseBindingDigests = test.pins
			if len(test.pins) == 0 {
				operation.DatabaseBindingDigests = nil
			}
			values, err := route.Client.DispatchNativeWorkload(t.Context(), operation, proof, []byte(deliveryBearer), route.Signer)
			if err == nil || values != nil || permits.Load() != 2 || attempts.count() != 2 || vaultReads.Load() != 2 {
				t.Fatal("the native Guard used mismatched or absent database binding claims")
			}
			if test.pins != nil {
				if opened := receiveDatabaseProof(t, proofs); !slices.Equal(opened.DatabaseBindingDigests, []string{pin}) ||
					!receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) {
					t.Fatal("the original pin did not reach the signed opening phase")
				}
			} else if len(proofs) != 0 || len(observations) != 0 {
				t.Fatal("an opening without a database binding claim reached plan observation")
			}
		})
	}
	t.Run("database grant revoked between Guard observations", func(t *testing.T) {
		revokeDuringGuard.Store(true)
		response := databaseDeliveryPrepare(t, handler, claims.freshFederation(t, pods[1].request))
		assertDatabaseValueWithheld(t, response, http.StatusServiceUnavailable)
		opening := receiveDatabaseObservation(t, observations)
		closing := receiveDatabaseObservation(t, observations)
		if !opening || closing || len(observations) != 0 || exchanges.Load() != 4 || vaultReads.Load() != 2 || attempts.count() != 2 {
			t.Fatal("revocation did not stop delivery between ACL readback and the Guard challenge")
		}
		receiveDatabaseProof(t, proofs)
		grantActive.Store(true)
	})
	t.Run("provider pin changes between opening and read", func(t *testing.T) {
		changeDuringChallenge.Store(true)
		response := databaseDeliveryPrepare(t, handler, claims.freshFederation(t, pods[1].request))
		assertDatabaseValueWithheld(t, response, http.StatusServiceUnavailable)
		receiveDatabaseProof(t, proofs)
		if !receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) ||
			permits.Load() != 3 || vaultReads.Load() != 2 || attempts.count() != 2 {
			t.Fatal("the Guard consumed or read a pin that changed before authorization")
		}
	})
	t.Run("database grant revoked after the last read", func(t *testing.T) {
		revokeAfterRead.Store(true)
		response := databaseDeliveryPrepare(t, handler, claims.freshFederation(t, pods[1].request))
		assertDatabaseValueWithheld(t, response, http.StatusForbidden)
		receiveDatabaseProof(t, proofs)
		if !receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) ||
			vaultReads.Load() != 3 || attempts.count() != 3 || grantActive.Load() {
			t.Fatal("the test did not revoke approval after the guarded value was read")
		}
		grantActive.Store(true)
	})
	t.Run("retry signs the same database bindings with a fresh attempt", func(t *testing.T) {
		failObservationOnce.Store(true)
		before := exchanges.Load()
		response := databaseDeliveryPrepare(t, handler, claims.freshFederation(t, pods[0].request))
		var reply workloaddelivery.PrepareResponse
		if response.Code != http.StatusOK || !jwsv1.DecodeCanonical(response.Body.Bytes(), &reply) ||
			!slices.Equal(reply.Values, []workloaddelivery.PreparedValue{{FileName: fileName, Version: ref.Version, Value: databaseDeliveryValue}}) {
			t.Fatalf("fresh observation did not complete the authorized database read, HTTP %d", response.Code)
		}
		original, retried := receiveDatabaseProof(t, proofs), receiveDatabaseProof(t, proofs)
		if original.AttemptID == retried.AttemptID || original.Approval != retried.Approval || original.Reference != retried.Reference ||
			!slices.Equal(original.DatabaseBindingDigests, []string{pin}) || !slices.Equal(retried.DatabaseBindingDigests, []string{pin}) ||
			exchanges.Load() != before+1 || vaultReads.Load() != 4 || attempts.count() != 4 {
			t.Fatal("retry changed the approved database pins or consumed the failed opening")
		}
		for range 3 {
			if !receiveDatabaseObservation(t, observations) {
				t.Fatal("the originally approved grant changed across the retry")
			}
		}
	})
	t.Run("retry rechecks unavailable approval before dispatch in the same exchange", func(t *testing.T) {
		failClosingApprovalOnce.Store(true)
		beforeExchanges, beforeReads, beforePermits := exchanges.Load(), vaultReads.Load(), attempts.count()
		response := databaseDeliveryPrepare(t, handler, claims.freshFederation(t, pods[1].request))
		var reply workloaddelivery.PrepareResponse
		if response.Code != http.StatusOK || !jwsv1.DecodeCanonical(response.Body.Bytes(), &reply) ||
			!slices.Equal(reply.Values, []workloaddelivery.PreparedValue{{FileName: fileName, Version: ref.Version, Value: databaseDeliveryValue}}) ||
			failClosingApprovalOnce.Load() {
			t.Fatalf("read-only retry did not complete the exact database batch, HTTP %d", response.Code)
		}
		receiveDatabaseProof(t, proofs)
		if !receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) ||
			exchanges.Load() != beforeExchanges+1 || vaultReads.Load() != beforeReads+1 || attempts.count() != beforePermits+1 || len(proofs) != 0 {
			t.Fatal("the read-only retry repeated the exchange or Guard dispatch")
		}
	})
	t.Run("OAuth revoked during final approval withholds the batch", func(t *testing.T) {
		revokeDuringRelease.Store(true)
		defer authority.revoked.Store(false)
		beforeReads, beforePermits := vaultReads.Load(), attempts.count()
		response := databaseDeliveryPrepare(t, handler, claims.freshFederation(t, pods[0].request))
		assertDatabaseValueWithheld(t, response, http.StatusForbidden)
		receiveDatabaseProof(t, proofs)
		if !receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) ||
			!authority.revoked.Load() || vaultReads.Load() != beforeReads+1 || attempts.count() != beforePermits+1 {
			t.Fatal("the receipt was withheld without completing a guarded read and revoking OAuth during final approval")
		}
	})
	t.Run("ambiguous data read after permit consumption cannot retry", func(t *testing.T) {
		failDataReadOnce.Store(true)
		beforeExchanges, beforeReads, beforePermits := exchanges.Load(), vaultReads.Load(), attempts.count()
		request := claims.freshFederation(t, pods[0].request)
		assertDatabaseValueWithheld(t, databaseDeliveryPrepare(t, handler, request), http.StatusServiceUnavailable)
		receiveDatabaseProof(t, proofs)
		if !receiveDatabaseObservation(t, observations) || !receiveDatabaseObservation(t, observations) ||
			exchanges.Load() != beforeExchanges+1 || vaultReads.Load() != beforeReads+1 || attempts.count() != beforePermits+1 || len(proofs) != 0 {
			t.Fatal("the ambiguous data read retried or failed to consume exactly one permit")
		}
		request.AttemptID = uuid.NewString()
		assertDatabaseValueWithheld(t, databaseDeliveryPrepare(t, handler, request), http.StatusForbidden)
		if exchanges.Load() != beforeExchanges+2 || replays.Load() != 2 || vaultReads.Load() != beforeReads+1 ||
			attempts.count() != beforePermits+1 || len(proofs) != 0 {
			t.Fatal("the spent federation assertion reached another guarded read")
		}
	})
}

func setDatabaseDeliveryPlan(t *testing.T, fixture *provenanceFixture, ref workloaddelivery.Reference, fileName string) {
	t.Helper()
	address := fixture.key.Address
	const order = "notes"
	const version = "initial-1760000000123456"
	const slot = "DATABASE_URL"
	source := databaseidentity.SourceID(fixture.key.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, order)
	decl := fixture.target.Current.Spec
	decl.SchemaVersion = "2"
	decl.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: order, Class: spec.DatabaseClassPostgresSmall}}
	decl.Components[0].Replicas = proto.Int32(2)
	decl.Components[0].Bindings = []*ioriv1.EnvBinding{{Kind: "database", EnvName: slot, Key: "dsn",
		Ref: &ioriv1.ExternalRef{Id: source, Version: version}}}
	normalized, err := spec.NormalizeV1(decl, spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	fixture.target.Current.Spec, fixture.target.Current.SpecDigest = normalized.Spec, normalized.Digest
	fixture.target.Current.NormalizationVersion = spec.Version4
	fixture.plan.Bindings = []statusevidence.Binding{{Kind: "database", ID: source, Version: version, Slot: slot}}
	fixture.plan.Render = []effectreadback.WorkloadRenderBinding{effectreadback.NewWorkloadRenderBinding(slot, ref.Path, 1, "dsn", fileName)}
	carrier := "registry.test/tools/launcher@" + provenanceDigest("2")
	fixture.plan.Render[0].DatabaseBindingDigest = provenanceDigest("7")
	fixture.plan.LaunchPlanDigest, err = deploymentrender.FederatedLaunchPlanDigest(fixture.images.image, carrier, fixture.plan.Render,
		[]string{"/worker"}, *fixture.plan.DirectDelivery, fixture.plan.VaultAudience)
	if err != nil {
		t.Fatal(err)
	}
	fixture.query.LaunchPlanDigest = fixture.plan.LaunchPlanDigest
}

func newDatabaseDeliveryObserver(t *testing.T, fixture *provenanceFixture, primary vaultkv.Endpoint,
	serviceAccount, clientID string, projection WorkloadProjectionReader,
) (*ApprovalObserver, [2]databaseDeliveryPod, *databaseDeliveryAssertions) {
	t.Helper()
	address := fixture.key.Address
	_, launch, err := fixture.renderer.RenderBaselineLaunch(t.Context(), fixture.key, fixture.target, fixture.plan)
	if err != nil {
		t.Fatal(err)
	}
	approval, template := launch.DirectDeploymentApproval()
	if approval == nil {
		t.Fatal("database plan lacks its direct deployment approval")
	}
	const replicaSet = "worker-blue-b28f"
	const kubeToken = "read-only-kube"
	carrier := "registry.test/tools/launcher@" + provenanceDigest("2")
	namespacePath := "/api/v1/namespaces/" + address.AccountID
	podList := namespacePath + "/pods"
	apps := "/apis/apps/v1/namespaces/" + address.AccountID
	resource := func(kind, name, namespace, version, uid string) map[string]any {
		metadata := map[string]any{"name": name, "uid": uid, "resourceVersion": "21"}
		if namespace != "" {
			metadata["namespace"] = namespace
		}
		return map[string]any{"kind": kind, "apiVersion": version, "metadata": metadata}
	}
	deployment := resource("Deployment", "worker-blue", address.AccountID, "apps/v1", brokerUID("8"))
	deployment["spec"] = map[string]any{"selector": map[string]any{"matchLabels": fixture.labels}}
	rs := resource("ReplicaSet", replicaSet, address.AccountID, "apps/v1", brokerUID("5"))
	rs["metadata"].(map[string]any)["ownerReferences"] = []any{provenanceOwner("Deployment", "worker-blue", brokerUID("8"))}
	responses := map[string]any{
		namespacePath: resource("Namespace", address.AccountID, "", "v1", fixture.namespaceUID),
		namespacePath + "/serviceaccounts/" + address.ApplicationID: resource("ServiceAccount", address.ApplicationID, address.AccountID, "v1", fixture.serviceAccountUID),
		apps + "/deployments/worker-blue":                           deployment, apps + "/replicasets/" + replicaSet: rs,
	}
	items := make([]any, 0, 2)
	audits := make(map[kubeobserve.UID][]byte, 2)
	claims := &databaseDeliveryAssertions{claims: make(map[string]nativeReviewClaims, 4)}
	var pods [2]databaseDeliveryPod
	for i, ids := range [2][5]string{{"1", "4", "6", "7", "a"}, {"9", "b", "c", "d", "f"}} {
		query := fixture.query
		query.PodName = fmt.Sprintf("%s-replica-%d", replicaSet, i+1)
		query.PodUID = brokerUID(ids[0])
		auditID := brokerUID(ids[1])
		var pod map[string]any
		if err := json.Unmarshal(template, &pod); err != nil {
			t.Fatal(err)
		}
		pod["kind"], pod["apiVersion"] = "Pod", "v1"
		metadata := pod["metadata"].(map[string]any)
		metadata["name"], metadata["namespace"], metadata["uid"], metadata["resourceVersion"] = query.PodName, address.AccountID, query.PodUID, "40"
		metadata["ownerReferences"] = []any{provenanceOwner("ReplicaSet", replicaSet, brokerUID("5"))}
		provenanceAdmit(t, pod, carrier, *approval)
		pod["status"] = map[string]any{"phase": "Pending"}
		raw, err := json.Marshal(pod)
		if err != nil {
			t.Fatal(err)
		}
		birth, err := podshape.FinalCreate(raw)
		if err != nil {
			t.Fatal(err)
		}
		annotation := provenanceWebhook + "/" + podshape.AuditAnnotationKeyForPod(query.PodUID)
		audits[kubeobserve.UID(query.PodUID)] = fmt.Appendf(nil, `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","stage":"ResponseComplete","verb":"create",
			"auditID":%q,"requestURI":%q,"requestReceivedTimestamp":"2026-12-06T12:00:00Z","stageTimestamp":"2026-12-06T12:00:01Z",
			"user":{"username":%q},"objectRef":{"resource":"pods","namespace":%q},"responseStatus":{"code":201},"annotations":{%q:%q}}`,
			auditID, podList, provenanceCreator, address.AccountID, annotation, birth)
		responses[podList+"/"+query.PodName] = pod
		items = append(items, pod)
		identity := PodBinding{Namespace: address.AccountID, ServiceAccount: address.ApplicationID, ServiceAccountUID: fixture.serviceAccountUID,
			PodName: query.PodName, PodUID: query.PodUID}
		profile := testNativeReviewClaims()
		profile.Subject, profile.Audiences, profile.JWTID = identity.username(), []string{fixture.plan.DirectDelivery.SubjectTokenAudience}, brokerUID(ids[2])
		profile.Kubernetes = nativeReviewObject{Namespace: identity.Namespace,
			ServiceAccount: nativeReviewRef{Name: identity.ServiceAccount, UID: identity.ServiceAccountUID},
			Pod:            nativeReviewRef{Name: identity.PodName, UID: identity.PodUID}}
		federation := profile
		federation.Audiences, federation.JWTID = []string{provenanceFederationIssuer}, brokerUID(ids[3])
		profileJWT, federationJWT := testReviewAssertion(t, profile), testReviewAssertion(t, federation)
		claims.claims[string(profileJWT)], claims.claims[string(federationJWT)] = profile, federation
		pods[i] = databaseDeliveryPod{binding: identity, auditID: auditID, request: workloaddelivery.PrepareRequest{
			Version: workloaddelivery.PrepareWireVersion, AttemptID: brokerUID(ids[4]), Pod: query,
			ProfileAssertion: profileJWT, FederationAssertion: federationJWT,
		}}
	}
	responses[podList] = map[string]any{"kind": "PodList", "apiVersion": "v1", "metadata": map[string]string{"resourceVersion": "90"}, "items": items}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, found := responses[r.URL.Path]
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+kubeToken || !found {
			t.Error("unexpected Kubernetes read in the database delivery fixture")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(data)
	}))
	t.Cleanup(api.Close)
	observer, err := NewApprovalObserver(ApprovalObserverConfig{
		Key: fixture.key, ClusterID: fixture.plan.ClusterID, ComponentID: fixture.plan.ComponentID, ServiceAccountID: serviceAccount, ClientID: clientID,
		FederationTokenAudience: provenanceFederationIssuer, Vault: primary,
		Kubernetes: kubeobserve.PodProvenanceConfig{NamespaceUID: kubeobserve.UID(fixture.namespaceUID), Config: kubeobserve.Config{
			Origin: api.URL, RootCAs: databaseDeliveryRoots(api), Namespace: address.AccountID, MatchLabels: fixture.labels, Timeout: time.Second,
			Credentials: func(context.Context) (string, error) { return kubeToken, nil }},
			Deployment: &kubeobserve.DeploymentProvenancePin{Name: "worker-blue", UID: kubeobserve.UID(brokerUID("8")),
				ServiceAccountName: address.ApplicationID, ServiceAccountUID: kubeobserve.UID(fixture.serviceAccountUID)}},
		Renderer: fixture.renderer, Authority: fixture, Targets: fixture, Fence: &databaseDeliveryFence{reader: fixture}, Projection: projection,
		AuditWebhook: provenanceWebhook, PodCreator: provenanceCreator,
		Audit: provenanceAuditRead(func(_ context.Context, uid kubeobserve.UID) ([]byte, error) {
			return bytes.Clone(audits[uid]), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return observer, pods, claims
}

// The shared provenance fixture counts reads without its own synchronization.
type databaseDeliveryFence struct {
	mu     sync.Mutex
	reader effectreadback.WorkloadFenceReader
}

func (f *databaseDeliveryFence) ReadWorkloadFence(ctx context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reader.ReadWorkloadFence(ctx, q)
}

func newDatabaseDeliveryTokenReviewer(t *testing.T, claims *databaseDeliveryAssertions, reviews *atomic.Int32) *TokenReviewer {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
		var request tokenReviewRequest
		if r.Method != http.MethodPost || r.URL.Path != tokenReviewPath || r.Header.Get("Authorization") != "Bearer "+testReviewBearer ||
			json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("unexpected Kubernetes TokenReview for database delivery")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		claim, found := claims.lookup(request.Spec.Token)
		if !found || !soleReviewValue(request.Spec.Audiences, claim.Audiences[0]) {
			t.Error("TokenReview used a different assertion or audience")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := testReviewReceipt(request)
		reply.Status.Audiences = claim.Audiences
		reply.Status.User.Username, reply.Status.User.UID = claim.Subject, claim.Kubernetes.ServiceAccount.UID
		reply.Status.User.Groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + claim.Kubernetes.Namespace, "system:authenticated"}
		reply.Status.User.Extra = map[string][]string{reviewPodNameKey: {claim.Kubernetes.Pod.Name}, reviewPodUIDKey: {claim.Kubernetes.Pod.UID},
			reviewCredentialID: {"JTI=" + claim.JWTID}}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(server.Close)
	reviewer, err := NewTokenReviewer(testReviewConfig(server))
	if err != nil {
		t.Fatal(err)
	}
	return reviewer
}

type databaseDeliveryAttemptStore struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (s *databaseDeliveryAttemptStore) Consume(_ context.Context, id string, expiry time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, duplicate := s.used[id]; duplicate {
		return false, nil
	}
	s.used[id] = expiry
	return true, nil
}

func (s *databaseDeliveryAttemptStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.used)
}

func newDatabaseDeliveryGuard(t *testing.T, fixture *provenanceFixture, endpoint vaultkv.Endpoint,
	observer *ApprovalObserver, authority dynamicPrepareTokenAuthority, roots *x509.CertPool, proofs chan<- workloadgrant.Request,
	authorize vaultpath.DatabaseReadAuthority,
) (ProtectedReadRoute, *databaseDeliveryAttemptStore) {
	t.Helper()
	proofConfig := workloadgrant.Config{InstallationID: fixture.key.InstallationID, ClusterID: fixture.plan.ClusterID,
		ProfileID: fixture.plan.ProfileID, ProfileDigest: fixture.plan.ProfileDigest, Audience: "https://guard.test",
		OAuthIssuer: authority.Issuer(), VaultAudience: authority.Audience(), Endpoint: endpoint}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := workloadgrant.NewSigner(proofConfig, vaultgrant.SigningKey{Issuer: "https://delivery.test", KeyID: "proof", Key: private})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadgrant.NewVerifier(proofConfig, vaultgrant.RoleKey{Issuer: "https://delivery.test", KeyID: "proof", Key: public})
	if err != nil {
		t.Fatal(err)
	}
	observe, err := NewNativeWorkloadRouteObserver(endpoint, observer, authority.Audience())
	if err != nil {
		t.Fatal(err)
	}
	attempts := &databaseDeliveryAttemptStore{used: make(map[string]time.Time)}
	guard, err := vaultpath.NewNativeDatabaseWorkloadHandler(vaultpath.Config{Endpoint: endpoint, CallerURI: "spiffe://test/projection/reader",
		RootCAs: roots, Timeout: time.Second}, verifier,
		func(context.Context, workloadgrant.Approval) (vaultpath.NativeWorkloadScope, error) {
			return vaultpath.NativeWorkloadScope{Projection: func(ctx context.Context, req workloadgrant.Request, digest string) (time.Time, error) {
				proofs <- req
				return observe(context.WithValue(ctx, databaseGuardObservation{}, true), req, digest)
			}}, nil
		}, func(approval workloadgrant.Approval) (vaultpath.Authority, func(), error) {
			if "service_account:"+approval.ServiceAccountID != authority.actor.SubjectID || approval.ClientID != authority.actor.ClientID {
				t.Error("the Guard selected a separate principal for a replica")
				return nil, nil, ErrApprovalDenied
			}
			return databaseDeliveryAuthority{authority}, nil, nil
		}, attempts, authorize)
	if err != nil {
		t.Fatal(err)
	}
	transport := projectionTestOwner(t, guard.ServeHTTP)
	client, err := vaultpath.NewClient(vaultpath.ClientConfig{Endpoint: endpoint, Origin: transport.Origin, PeerURI: transport.PeerURI,
		ClientCertificate: transport.ClientCertificate, RootCAs: transport.RootCAs, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return ProtectedReadRoute{Signer: signer, Client: client, Database: true}, attempts
}

func databaseDeliveryRoots(server *httptest.Server) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return roots
}

func databaseDeliveryPrepare(t *testing.T, handler http.Handler, input workloaddelivery.PrepareRequest) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := workloaddelivery.EncodePrepare(input)
	if err != nil {
		t.Fatal(err)
	}
	response := serveDatabasePrepare(t.Context(), handler, raw)
	assertDatabasePrepareDeadline(t, response)
	return response.ResponseRecorder
}

func serveDatabasePrepare(ctx context.Context, handler http.Handler, raw []byte) *databasePrepareRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	response := &databasePrepareRecorder{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(response, r)
	return response
}

func assertDatabasePrepareDeadline(t *testing.T, response *databasePrepareRecorder) {
	t.Helper()
	if response.Code == http.StatusOK && (response.deadline.IsZero() || time.Until(response.deadline) > vaultkv.MaxOperationTime) {
		t.Fatal("the successful database response lacked a bounded release deadline")
	}
}

type databasePrepareRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *databasePrepareRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}

func assertDatabaseValueWithheld(t *testing.T, response *httptest.ResponseRecorder, status int) {
	t.Helper()
	if response.Code != status || bytes.Contains(response.Body.Bytes(), []byte(databaseDeliveryValue)) ||
		bytes.Contains(response.Body.Bytes(), []byte(`"values"`)) {
		t.Fatalf("rejected database delivery returned HTTP %d or a value receipt, expected HTTP %d", response.Code, status)
	}
}

func receiveDatabaseObservation(t *testing.T, observations <-chan bool) bool {
	t.Helper()
	select {
	case seen := <-observations:
		return seen
	default:
		t.Fatal("expected a Guard ACL observation")
		return false
	}
}

func receiveDatabaseProof(t *testing.T, proofs <-chan workloadgrant.Request) workloadgrant.Request {
	t.Helper()
	select {
	case proof := <-proofs:
		return proof
	case <-time.After(time.Second):
		t.Fatal("the native Guard did not verify the database proof")
		return workloadgrant.Request{}
	}
}
