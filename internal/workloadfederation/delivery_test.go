// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const deliveryBearer = "workload.native.jwt"

type deliveryTestAuthority struct {
	actor   access.Actor
	revoked *atomic.Bool
}

func (a deliveryTestAuthority) Issuer() string   { return "https://kaname.test" }
func (a deliveryTestAuthority) Audience() string { return "https://vault.test" }
func (a deliveryTestAuthority) Authenticate(context.Context, string) (access.Actor, error) {
	return a.actor, nil
}
func (a deliveryTestAuthority) Revalidate(ctx context.Context, actor access.Actor) error {
	if actor != a.actor || a.revoked.Load() {
		return access.ErrUnauthenticated
	}
	return ctx.Err()
}

func (a deliveryTestAuthority) WithOriginalCredential(ctx context.Context, actor access.Actor, digest [32]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error) error {
	if actor != a.actor || digest != sha256.Sum256([]byte(deliveryBearer)) {
		return access.ErrUnauthenticated
	}
	if err := preflight(ctx); err != nil {
		return err
	}
	return use(ctx, []byte(deliveryBearer))
}

func TestDeliveryReadsACompleteBatchWithBoundedParallelism(t *testing.T) {
	approval := issuanceJobApproval()
	var revoked atomic.Bool
	authority := deliveryTestAuthority{revoked: &revoked, actor: access.Actor{SubjectID: "service_account:" + approval.ServiceAccountID,
		ClientID: approval.ClientID, AccountID: approval.Scope.AccountID, ExpiresAt: time.Now().Add(time.Minute)}}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "kv", Namespace: approval.Scope.VaultNamespace,
		AuthMode: vaultkv.AuthProtectedOAuth}
	config := workloadgrant.Config{InstallationID: approval.Scope.InstallationID, ClusterID: approval.Scope.ClusterID,
		ProfileID: approval.Scope.ProfileID, ProfileDigest: approval.Scope.ProfileDigest, Audience: "https://guard.test",
		OAuthIssuer: authority.Issuer(), VaultAudience: authority.Audience(), Endpoint: endpoint, JobTargetID: approval.Job.TargetID}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := workloadgrant.NewSigner(config, vaultgrant.SigningKey{Issuer: "https://delivery.test", KeyID: "proof", Key: private})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadgrant.NewVerifier(config, vaultgrant.RoleKey{Issuer: "https://delivery.test", KeyID: "proof", Key: public})
	if err != nil {
		t.Fatal(err)
	}
	credential := Credential{Actor: authority.actor, Digest: sha256.Sum256([]byte(deliveryBearer)), ExpiresAt: authority.actor.ExpiresAt}
	var active, firstWave atomic.Int32
	var failRead atomic.Bool
	var exchanges atomic.Int32
	started := make(chan struct{})
	guard := projectionTestOwner(t, func(w http.ResponseWriter, r *http.Request) {
		if active.Add(1) > 4 {
			t.Error("workload operation concurrency exceeded the delivery budget")
		}
		defer active.Add(-1)
		if firstWave.Add(1) == 4 {
			close(started)
		}
		select {
		case <-started:
		case <-r.Context().Done():
			return
		}
		token := vaultgrant.ProtectedToken{Actor: authority.actor, Issuer: authority.Issuer(), Audience: authority.Audience(), Digest: credential.Digest}
		req, err := verifier.Verify(time.Now(), r.Header.Get(vaultpath.ProofHeader), token)
		if err != nil || r.Header.Get(vaultpath.TokenHeader) != "Bearer "+deliveryBearer || r.Header.Get(vaultpath.NamespaceHeader) != endpoint.Namespace ||
			req.Approval != approval || req.Reference.Version != "1" || len(req.Keys) != 1 || req.Keys[0] != "value" ||
			r.Method != http.MethodGet || r.URL.Path != "/v1/"+req.Reference.Path || r.URL.RawQuery != "version=1" {
			t.Error("guard did not receive the exact binding and credential")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if failRead.Load() && req.Reference.Path == "kv/data/ref-3" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"attemptId":%q,"values":["ready"],"vaultVersion":"1","version":1}`, req.AttemptID)
	})
	client, err := vaultpath.NewClient(vaultpath.ClientConfig{Endpoint: endpoint, Origin: guard.Origin, PeerURI: guard.PeerURI,
		ClientCertificate: guard.ClientCertificate, RootCAs: guard.RootCAs, Timeout: time.Second * 3})
	if err != nil {
		t.Fatal(err)
	}
	recordedAt := time.Now().UTC()
	var recorded []jobissuance.Attempt
	var rejectStore, revokeDuringWAL bool
	recorder := issuanceRecorderFunc(func(_ context.Context, attempt jobissuance.Attempt) (jobissuance.Receipt, error) {
		recorded = append(recorded, attempt)
		if rejectStore {
			return jobissuance.Receipt{}, errors.New("private PostgreSQL details")
		}
		if revokeDuringWAL {
			revoked.Store(true)
		}
		return jobissuance.Receipt{Digest: attempt.Digest(), RecordedAt: recordedAt}, nil
	})
	owner := DeliveryOwner{jobTargetID: approval.Job.TargetID, jobIssuance: recorder,
		token:  &TokenClient{authority: authority, issuer: authority.Issuer(), audience: authority.Audience()},
		routes: map[string]ProtectedReadRoute{"kv": {Signer: signer, Client: client}}}
	bindings := make([]workloaddelivery.Binding, 8)
	for i := range bindings {
		bindings[i] = workloaddelivery.Binding{Reference: workloaddelivery.Reference{Path: fmt.Sprintf("kv/data/ref-%d", i), Version: "1"},
			Kind: "config", Key: "value", FileName: fmt.Sprintf("file-%d", i)}
	}
	owner.broker = issuanceBroker(approval, &bindings, brokerExchangeFunc(func(ctx context.Context, _ []byte,
		_ TokenIdentity, use func(context.Context, Credential) error,
	) error {
		exchanges.Add(1)
		return use(ctx, credential)
	}))
	prepare := func(id string) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
		return owner.Prepare(t.Context(), workloaddelivery.PrepareRequest{
			Version: workloaddelivery.PrepareWireVersion, AttemptID: brokerUID(id), Pod: approval.Query,
			ProfileAssertion: []byte("profile.jwt.sig"), FederationAssertion: []byte("federation.jwt.sig"),
			JobPrepareVersion: workloaddelivery.DurableJobPrepareVersion,
		})
	}
	result, receipt, err := prepare("8")
	if err != nil || len(result) != len(bindings) || len(recorded) != 1 || receipt == nil ||
		receipt.ReceiptDigest != recorded[0].Digest() || !receipt.Matches(approval.Scope, approval.Query, brokerUID("8")) || firstWave.Load() != int32(len(bindings)) {
		t.Fatalf("parallel approved read failed: %v", err)
	}
	for i, item := range result {
		if item.FileName != bindings[i].FileName || item.Value != "ready" || item.Version != 1 {
			t.Fatal("delivery did not preserve the complete approved file set")
		}
	}
	for _, private := range []string{deliveryBearer, "profile.jwt.sig", "federation.jwt.sig", "ready", "kv/data/ref-3", "site-a", `"key":"value"`} {
		if strings.Contains(recorded[0].CanonicalMetadata(), private) {
			t.Fatalf("receipt disclosed private material %q", private)
		}
	}
	slices.Reverse(bindings)
	if values, retry, err := prepare("8"); err != nil || len(values) != len(bindings) || retry == nil || *retry != *receipt ||
		firstWave.Load() != 2*int32(len(bindings)) || exchanges.Load() != 2 || recorded[0].Digest() != recorded[1].Digest() {
		t.Fatal("an exact issuance replay failed to reauthorize and read the complete guarded binding set")
	}
	failRead.Store(true)
	if partial, receipt, err := prepare("9"); err != ErrApprovalUnavailable || partial != nil || receipt != nil || len(recorded) != 2 {
		t.Fatal("one failed guarded read exposed a partial batch or recorded issuance")
	}
	failRead.Store(false)
	rejectStore = true
	if values, receipt, err := prepare("a"); err != ErrApprovalUnavailable || values != nil || receipt != nil || len(recorded) != 3 {
		t.Fatal("an unavailable receipt store exposed a successful batch")
	}
	rejectStore = false
	revokeDuringWAL = true
	if values, receipt, err := prepare("b"); !errors.Is(err, access.ErrUnauthenticated) || values != nil || receipt != nil || len(recorded) != 4 {
		t.Fatal("revocation during WAL confirmation exposed the prepared batch")
	}
}

func TestWorkloadReadApprovalUsesEveryDatabaseSlotOfTheExactReference(t *testing.T) {
	approval := brokerApproval()
	ref := workloaddelivery.Reference{Path: "db/data/orders/notes", Version: "1"}
	otherRef := workloaddelivery.Reference{Path: "db/data/orders/other", Version: "1"}
	requestedPins := []string{provenanceDigest("1"), provenanceDigest("2")}
	slots := []workloaddelivery.Binding{
		{Reference: ref, Kind: "database", Key: "dsn", FileName: "notes", DatabaseBindingDigest: requestedPins[1]},
		{Reference: otherRef, Kind: "database", Key: "dsn", FileName: "other", DatabaseBindingDigest: provenanceDigest("3")},
		{Reference: ref, Kind: "database", Key: "ca", FileName: "ca", DatabaseBindingDigest: requestedPins[0]},
		{Reference: ref, Kind: "database", Key: "dsn", FileName: "same-notes", DatabaseBindingDigest: requestedPins[1]},
	}
	request := workloadgrant.Request{Approval: approval, Reference: ref, Keys: []string{"ca", "dsn"}, DatabaseBindingDigests: requestedPins}
	if !matchesWorkloadReadApproval(request, &DeliveryApproval{Approval: approval, Bindings: slots}) {
		t.Fatal("the exact distinct database pins and selected keys were not accepted")
	}
	for _, test := range []struct {
		name string
		pins []string
	}{
		{name: "missing claim"},
		{name: "subset of approved database pins", pins: requestedPins[:1]},
		{name: "pin from another reference", pins: []string{requestedPins[0], provenanceDigest("3")}},
		{name: "extra pin", pins: []string{requestedPins[0], requestedPins[1], provenanceDigest("3")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request.DatabaseBindingDigests = test.pins
			if matchesWorkloadReadApproval(request, &DeliveryApproval{Approval: approval, Bindings: slots}) {
				t.Fatal("the proof did not name exactly every database pin on the selected reference")
			}
		})
	}
	managed := workloaddelivery.Binding{Reference: ref, Kind: "secret", Key: "ca", FileName: "managed"}
	request.DatabaseBindingDigests = requestedPins
	if matchesWorkloadReadApproval(request, &DeliveryApproval{Approval: approval, Bindings: append(slots, managed)}) {
		t.Fatal("one reference mixed database and managed slots")
	}
	request.Keys = []string{managed.Key}
	current := &DeliveryApproval{Approval: approval, Bindings: []workloaddelivery.Binding{managed}}
	if matchesWorkloadReadApproval(request, current) {
		t.Fatal("a managed-only reference accepted a database claim")
	}
	request.DatabaseBindingDigests = nil
	if !matchesWorkloadReadApproval(request, current) {
		t.Fatal("the managed-only reference stopped accepting the existing proof shape")
	}
}
