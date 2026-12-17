// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDynamicPrepareBindsReviewedPodToCurrentDeployment(t *testing.T) {
	for _, tc := range []struct {
		name, change    string
		status, reviews int32
		resolves        int
		dispatches      int32
	}{
		{name: "live pending Pod", status: 200, reviews: 2, resolves: 1, dispatches: 1},
		{name: "different query UID", change: "query", status: 403},
		{name: "different federation ServiceAccount UID", change: "second", status: 403, reviews: 2},
		{name: "duplicate credential identity", change: "duplicate", status: 403, reviews: 2},
		{name: "resolver returned another tenant", change: "tenant", status: 403, reviews: 2, resolves: 1},
		{name: "foreign live ReplicaSet parent", change: "ancestry", status: 403, reviews: 2, resolves: 1},
		{name: "rotated enrollment during approval", change: "rotation", status: 403, reviews: 2, resolves: 1},
		{name: "guard preflight unavailable", change: "guard", status: 503, reviews: 2, resolves: 1, dispatches: 2},
		{name: "transient preflight", change: "transient", status: 200, reviews: 2, resolves: 1, dispatches: 2},
		{name: "guard denied", change: "denied", status: 503, reviews: 2, resolves: 1, dispatches: 1},
		{name: "failure after challenge", change: "closing", status: 503, reviews: 2, resolves: 1, dispatches: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newProvenanceFixture(t)
			if tc.change == "ancestry" {
				fixture.replicaSetParentUID = brokerUID("9")
			}
			observerConfig := fixture.config(t)
			observerConfig.ServiceAccountID, observerConfig.ClientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
			fixture.target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
				ClusterId: observerConfig.ClusterID, ServiceAccountId: observerConfig.ServiceAccountID, ClientId: observerConfig.ClientID,
				Audience: fixture.plan.VaultAudience, ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
			}
			if tc.change == "rotation" {
				observerConfig.Targets = dynamicPrepareTarget(func(context.Context, string) (*ioriv1.ControllerTarget, error) {
					latest := proto.CloneOf(fixture.target)
					latest.LiveWorkloadIdentity.ClientId = "soc0123456789abcdefh"
					return latest, nil
				})
			}
			observer, err := NewApprovalObserver(observerConfig)
			if err != nil {
				t.Fatal(err)
			}
			pod := PodBinding{Namespace: fixture.key.Address.AccountID, ServiceAccount: fixture.key.Address.ApplicationID,
				ServiceAccountUID: fixture.serviceAccountUID, PodName: fixture.query.PodName, PodUID: fixture.query.PodUID}
			if tc.change == "tenant" {
				pod.Namespace = "acc0123456789abcdefh"
			}
			profile := testNativeReviewClaims()
			profile.Subject = pod.username()
			profile.Kubernetes = nativeReviewObject{Namespace: pod.Namespace,
				ServiceAccount: nativeReviewRef{Name: pod.ServiceAccount, UID: pod.ServiceAccountUID},
				Pod:            nativeReviewRef{Name: pod.PodName, UID: pod.PodUID}}
			profile.Audiences, profile.JWTID = []string{fixture.plan.DirectDelivery.SubjectTokenAudience}, brokerUID("6")
			federation := profile
			federation.Audiences, federation.JWTID = []string{provenanceFederationIssuer}, brokerUID("7")
			if tc.change == "second" {
				federation.Kubernetes.ServiceAccount.UID = brokerUID("9")
			}
			if tc.change == "duplicate" {
				federation.JWTID = profile.JWTID
			}
			assertion := testReviewAssertion(t, profile)
			federationAssertion := testReviewAssertion(t, federation)
			var reviews, exchanges, reads atomic.Int32
			reviewer := dynamicPrepareReviewer(t, assertion, federationAssertion, profile, federation, &reviews)
			route, token := dynamicPrepareRoute(t, fixture, observerConfig, federationAssertion, &exchanges, &reads, tc.change)
			resolves, closes := 0, 0
			handler, err := NewDynamicPrepareHandler(DynamicPrepareConfig{
				InstallationID: fixture.key.InstallationID, ClusterID: observerConfig.ClusterID,
				ProfileTokenAudience: profile.Audiences[0], FederationTokenAudience: federation.Audiences[0],
				Reviewer: reviewer, Routes: []ProtectedReadRoute{route},
				Resolve: func(ctx context.Context, reviewed PodBinding, query ApprovalQuery) (ResolvedDeploymentDelivery, error) {
					resolves++
					deadline, ok := ctx.Deadline()
					if remaining := time.Until(deadline); !ok || remaining <= workloaddelivery.MaxPrepareDuration || remaining > workloaddelivery.MaxDeploymentPrepareDuration {
						t.Fatalf("native Prepare aggregate deadline %v", remaining)
					}
					if reviews.Load() != 2 || reviewed != pod || query != fixture.query {
						t.Fatal("scope resolved without both reviews of the exact Pod")
					}
					return ResolvedDeploymentDelivery{Observer: observer, Token: token, Close: func() { closes++ }}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			query := fixture.query
			if tc.change == "query" {
				query.PodUID = brokerUID("9")
			}
			request := workloaddelivery.PrepareRequest{Version: workloaddelivery.PrepareWireVersion, AttemptID: brokerUID("a"), Pod: query,
				ProfileAssertion: assertion, FederationAssertion: federationAssertion}
			wire, err := workloaddelivery.EncodePrepare(request)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(wire))
			req.Header.Set("Content-Type", "application/json")
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != int(tc.status) || reviews.Load() != tc.reviews || resolves != tc.resolves || closes != resolves {
				t.Fatalf("status %d, reviews %d, resolution %d, cleanup %d, OAuth %d, guard %d",
					response.Code, reviews.Load(), resolves, closes, exchanges.Load(), reads.Load())
			}
			if tc.status == http.StatusOK {
				var reply workloaddelivery.PrepareResponse
				if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || reply.AttemptID != request.AttemptID ||
					reply.Pod != query || len(reply.Values) != 1 || reply.Values[0] != (workloaddelivery.PreparedValue{FileName: "mode.json", Version: "1", Value: "ready"}) ||
					exchanges.Load() != 1 || reads.Load() != tc.dispatches {
					t.Fatalf("approved Pod did not receive its exact bound value: %v", err)
				}
			} else if tc.dispatches != 0 {
				if exchanges.Load() != 1 || reads.Load() != tc.dispatches {
					t.Fatal("guard failure changed the expected exchange or observation count")
				}
			} else if exchanges.Load() != 0 || reads.Load() != 0 {
				t.Fatal("rejected Pod caused an OAuth exchange or guarded read")
			}
		})
	}
}

func dynamicPrepareReviewer(t *testing.T, profileToken, federationToken []byte, profile, federation nativeReviewClaims,
	reviews *atomic.Int32,
) *TokenReviewer {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
		var request tokenReviewRequest
		if r.Method != http.MethodPost || r.URL.Path != tokenReviewPath || r.Header.Get("Authorization") != "Bearer "+testReviewBearer ||
			json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("unexpected TokenReview request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var claim nativeReviewClaims
		switch request.Spec.Token {
		case string(profileToken):
			claim = profile
		case string(federationToken):
			claim = federation
		}
		if len(claim.Audiences) != 1 || !soleReviewValue(request.Spec.Audiences, claim.Audiences[0]) {
			t.Error("TokenReview used the wrong assertion or audience")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := testReviewReceipt(request)
		reply.Status.Audiences = claim.Audiences
		reply.Status.User.Username, reply.Status.User.UID = claim.Subject, claim.Kubernetes.ServiceAccount.UID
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

type dynamicPrepareTarget func(context.Context, string) (*ioriv1.ControllerTarget, error)

func (f dynamicPrepareTarget) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	return f(ctx, environment)
}

type dynamicPrepareTokenAuthority struct {
	deliveryTestAuthority
	audience string
}

func (a dynamicPrepareTokenAuthority) Audience() string { return a.audience }

func dynamicPrepareRoute(t *testing.T, fixture *provenanceFixture, observer ApprovalObserverConfig, assertion []byte,
	exchanges, reads *atomic.Int32, change string,
) (ProtectedReadRoute, *TokenClient) {
	t.Helper()
	actor := access.Actor{SubjectID: "service_account:" + observer.ServiceAccountID, ClientID: observer.ClientID,
		AccountID: fixture.key.Address.AccountID, ExpiresAt: time.Now().Add(time.Minute)}
	authority := dynamicPrepareTokenAuthority{deliveryTestAuthority{actor: actor, revoked: new(atomic.Bool)}, fixture.plan.VaultAudience}
	oauth := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		exchanges.Add(1)
		if req.URL.Path != tokenEndpoint || req.ParseForm() != nil || req.Form.Get("assertion") != string(assertion) {
			t.Error("OAuth did not receive the reviewed federation assertion")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":30,"scope":""}`, deliveryBearer)
	}))
	t.Cleanup(oauth.Close)
	roots := x509.NewCertPool()
	roots.AddCert(oauth.Certificate())
	token, err := NewTokenClient(TokenConfig{Origin: oauth.URL, Audience: authority.Audience(), RootCAs: roots, Timeout: time.Second}, authority)
	if err != nil {
		t.Fatal(err)
	}
	proofConfig := workloadgrant.Config{InstallationID: fixture.key.InstallationID, ClusterID: observer.ClusterID,
		ProfileID: fixture.plan.ProfileID, ProfileDigest: fixture.plan.ProfileDigest, Audience: "https://guard.test",
		OAuthIssuer: authority.Issuer(), VaultAudience: authority.Audience(), Endpoint: observer.Vault}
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
	var firstAttempt atomic.Pointer[string]
	guard := projectionTestOwner(t, func(w http.ResponseWriter, r *http.Request) {
		attempt := reads.Add(1)
		credential := vaultgrant.ProtectedToken{Actor: actor, Issuer: authority.Issuer(), Audience: authority.Audience(), Digest: sha256.Sum256([]byte(deliveryBearer))}
		proof, err := verifier.VerifyObservation(time.Now(), r.Header.Get(vaultpath.ProofHeader), credential)
		if err != nil || proof.Approval.Query != fixture.query || proof.Approval.RootControllerUID != brokerUID("8") ||
			proof.Reference.Path != "iori/data/config/mode/2" || r.Header.Get(vaultpath.TokenHeader) != "Bearer "+deliveryBearer ||
			r.Method != http.MethodPost || r.URL.Path != "/v1/"+proof.Reference.Path || r.URL.RawQuery != "version=1" ||
			r.Header.Get("Content-Type") != "application/jose" || !slices.Equal(r.TransferEncoding, []string{"chunked"}) ||
			proof.Deadline.Sub(proof.StartedAt) > vaultkv.MaxOperationTime {
			t.Errorf("guard rejected the scoped native opening proof: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			t.Errorf("guard could not enter full duplex: %v", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if attempt == 1 {
			firstAttempt.Store(&proof.AttemptID)
		} else if first := firstAttempt.Load(); first == nil || *first == proof.AttemptID {
			t.Error("retry reused a signed attempt")
		}
		if change == "denied" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if change == "guard" || (change == "transient" && attempt == 1) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		challenge := brokerUID("e")
		const challengeHeader = "Iori-Workload-Challenge"
		w.Header().Set(challengeHeader, challenge)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del(challengeHeader)
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, workloadgrant.MaxProofBytes))
		closing, verifyErr := verifier.Verify(time.Now(), string(raw), credential)
		if readErr != nil || verifyErr != nil || closing.AttemptID != challenge || closing.Approval != proof.Approval ||
			closing.Endpoint != proof.Endpoint || closing.Reference != proof.Reference || !slices.Equal(closing.Keys, proof.Keys) ||
			closing.Deadline.Sub(closing.StartedAt) > vaultkv.MaxOperationTime {
			t.Errorf("guard rejected the challenged native closing proof: read error %v, proof error %v", readErr, verifyErr)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if change == "closing" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"attemptId":%q,"values":["ready"],"vaultVersion":"1","version":1}`, closing.AttemptID)
	})
	client, err := vaultpath.NewClient(vaultpath.ClientConfig{Endpoint: observer.Vault, Origin: guard.Origin, PeerURI: guard.PeerURI,
		ClientCertificate: guard.ClientCertificate, RootCAs: guard.RootCAs, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return ProtectedReadRoute{Signer: signer, Client: client}, token
}
