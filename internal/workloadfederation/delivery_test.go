// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const deliveryBearer = "workload.native.jwt"

type deliveryTestAuthority struct{ actor access.Actor }

func (a deliveryTestAuthority) Issuer() string   { return "https://kaname.test" }
func (a deliveryTestAuthority) Audience() string { return "https://vault.test" }
func (a deliveryTestAuthority) Authenticate(context.Context, string) (access.Actor, error) {
	return a.actor, nil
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
	approval := brokerApproval()
	authority := deliveryTestAuthority{actor: access.Actor{SubjectID: "service_account:" + approval.ServiceAccountID,
		ClientID: approval.ClientID, AccountID: approval.Scope.AccountID, ExpiresAt: time.Now().Add(time.Minute)}}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "kv", Namespace: approval.Scope.VaultNamespace,
		AuthMode: vaultkv.AuthProtectedOAuth}
	config := workloadgrant.Config{InstallationID: approval.Scope.InstallationID, ClusterID: approval.Scope.ClusterID,
		ProfileID: approval.Scope.ProfileID, ProfileDigest: approval.Scope.ProfileDigest, Audience: "https://guard.test",
		OAuthIssuer: authority.Issuer(), VaultAudience: authority.Audience(), Endpoint: endpoint}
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
	owner := DeliveryOwner{token: &TokenClient{authority: authority, issuer: authority.Issuer(), audience: authority.Audience()},
		routes: map[string]ProtectedReadRoute{"kv": {Signer: signer, Client: client}}}
	bindings := make([]workloaddelivery.Binding, 8)
	for i := range bindings {
		bindings[i] = workloaddelivery.Binding{Reference: workloaddelivery.Reference{Path: fmt.Sprintf("kv/data/ref-%d", i), Version: "1"},
			Kind: "config", Key: "value", FileName: fmt.Sprintf("file-%d", i)}
	}
	result, err := owner.readApproved(t.Context(), approval, credential, bindings)
	if err != nil || len(result) != len(bindings) {
		t.Fatalf("parallel approved read failed: %v", err)
	}
	for i, item := range result {
		if item.FileName != bindings[i].FileName || item.Value != "ready" || item.Version != 1 {
			t.Fatal("delivery did not preserve the complete approved file set")
		}
	}
	failRead.Store(true)
	if partial, err := owner.readApproved(t.Context(), approval, credential, bindings); err == nil || partial != nil {
		t.Fatal("delivery returned a partial file set after one guarded read failed")
	}
}
