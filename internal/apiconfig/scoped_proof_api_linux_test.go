//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestScopedVaultProofRuleDigestPinsOrderedCanonicalArray(t *testing.T) {
	const empty = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
	if scopedProofRulesDigest(nil) != empty || scopedProofRulesDigest([]vaultgrant.ACLProfile{}) != empty {
		t.Fatal("empty proof rules did not use the canonical array")
	}
	first := vaultgrant.ACLProfile{Capability: "read", Path: "mount/data/first"}
	second := vaultgrant.ACLProfile{Capability: "read", Path: "mount/data/second"}
	wire := `[{"capability":"read","path":"mount/data/first"},{"capability":"read","path":"mount/data/second"}]`
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(wire)))
	if scopedProofRulesDigest([]vaultgrant.ACLProfile{first, second}) != want ||
		scopedProofRulesDigest([]vaultgrant.ACLProfile{second, first}) == want ||
		scopedProofRulesDigest([]vaultgrant.ACLProfile{first}) == want {
		t.Fatal("proof digest did not pin the entire ordered rule set")
	}
}

func TestScopedVaultProofRejectsInvalidDeliveryGrants(t *testing.T) {
	check, app, selection, _ := proofFixture(true)
	scope := workloadFactFixture().Scope
	for _, tc := range []struct {
		name string
		edit func(*Config, *deliveryReader)
	}{
		{"no controller", func(c *Config, _ *deliveryReader) { c.VaultProjectionAuthority.ControllerProof = false }},
		{"general projection caller", func(c *Config, g *deliveryReader) { c.VaultProjectionAuthority.CallerURIs = []string{g.Caller} }},
		{"delivery peer", func(_ *Config, g *deliveryReader) { g.Caller = deliveryProjectionCaller }},
		{"no proof grant", func(_ *Config, g *deliveryReader) { g.Proof = nil }},
		{"material access", func(_ *Config, g *deliveryReader) { g.ConfigMaps = []string{} }},
		{"pod access", func(_ *Config, g *deliveryReader) { g.Deployment = &scopedPodGrant{} }},
		{"other target", func(_ *Config, g *deliveryReader) { g.Target = "native-jobs" }},
		{"wrong environment", func(_ *Config, g *deliveryReader) { g.Proof.Environment = "production" }},
		{"wrong service account", func(_ *Config, g *deliveryReader) { g.Proof.ServiceAccountID = g.Proof.ClientID }},
		{"wrong client", func(_ *Config, g *deliveryReader) { g.Proof.ClientID = g.Proof.ServiceAccountID }},
		{"no rule pins", func(_ *Config, g *deliveryReader) { g.Proof.RuleDigests = nil }},
		{"zero rule pin", func(_ *Config, g *deliveryReader) { g.Proof.RuleDigests = []string{strings.Repeat("0", 64)} }},
		{"uppercase rule pin", func(_ *Config, g *deliveryReader) { g.Proof.RuleDigests = []string{strings.Repeat("A", 64)} }},
		{"duplicate rule pin", func(_ *Config, g *deliveryReader) {
			g.Proof.RuleDigests = append(g.Proof.RuleDigests, g.Proof.RuleDigests[0])
		}},
		{"unsorted rule pins", func(_ *Config, g *deliveryReader) {
			g.Proof.RuleDigests = []string{strings.Repeat("f", 64), strings.Repeat("a", 64)}
		}},
		{"overlapping slot", func(c *Config, g *deliveryReader) {
			other, proof := *g, *g.Proof
			proof.Environment = "ien-00000000000000001"
			other.Proof = &proof
			c.WorkloadObservations.MaterialReaders = append(c.WorkloadObservations.MaterialReaders, other)
		}},
		{"shared peer pin", func(c *Config, g *deliveryReader) {
			other := *g
			other.Caller = apiruntime.DeploymentVaultProofCaller
			c.WorkloadObservations.MaterialReaders = append(c.WorkloadObservations.MaterialReaders, other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{VaultProjectionAuthority: &VaultProjectionAuthorityConfig{ControllerProof: true},
				WorkloadObservations: &workloadObservationSettings{MaterialReaders: []deliveryReader{{
					Caller: apiruntime.ScopedVaultProofCaller, SPKI: strings.Repeat("a", 64), Target: scope.Target,
					Account: app.AccountID, Application: app.ApplicationID, NamespaceUID: "namespace-uid", ServiceAccountUID: "service-account-uid",
					Proof: &scopedProofGrant{Project: app.ProjectID, Environment: "ien-00000000000000000", Component: "worker",
						ServiceAccountID: selection.row.ServiceAccountID, ClientID: check.ClientID, RuleDigests: []string{scopedProofRulesDigest(check.Required)}},
				}}}}
			if _, err := cfg.deliveryReaderGrants(scope); err != nil {
				t.Fatalf("valid fixture: %v", err)
			}
			tc.edit(&cfg, &cfg.WorkloadObservations.MaterialReaders[0])
			if _, err := cfg.deliveryReaderGrants(scope); err == nil {
				t.Fatal("invalid scoped Vault proof grant was accepted")
			}
		})
	}
}

func TestScopedVaultProofBindsRulesPeerAndBothLiveIdentityChecks(t *testing.T) {
	check, app, selection, native := proofFixture(true)
	scope := workloadFactFixture().Scope
	const environment, component = "ien-00000000000000000", "worker"
	const namespaceUID, serviceAccountUID = "namespace-uid", "service-account-uid"
	var identityChecks, staleAt atomic.Int32
	const token = "fixture-token"
	namespacePath := "/api/v1/namespaces/" + app.AccountID
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.RequestURI {
		case namespacePath:
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q,"uid":%q,"resourceVersion":"1"},"status":{"phase":"Active"}}`, app.AccountID, namespaceUID)
		case namespacePath + "/serviceaccounts/" + app.ApplicationID:
			uid := serviceAccountUID
			if identityChecks.Load() == staleAt.Load() {
				uid = "replacement-uid"
			}
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":%q,"namespace":%q,"uid":%q,"resourceVersion":"2"}}`, app.ApplicationID, app.AccountID, uid)
		default:
			t.Errorf("unexpected Kubernetes read %s", r.RequestURI)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer kube.Close()
	pool := x509.NewCertPool()
	pool.AddCert(kube.Certificate())
	identity, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: scope.Cluster, Origin: kube.URL, RootCAs: pool, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return token, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.InstallationFenceReader().CloseIdleConnections)

	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	roots, err := LoadRoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	peer := func(name, uri string, serial int64) (*tls.ConnectionState, string) {
		t.Helper()
		pair := orderAdmissionTestClientPair(t, dir, caFile, caKey, name, uri, serial)
		chains, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
		return &tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h2", HandshakeComplete: true,
			PeerCertificates: []*x509.Certificate{pair.Leaf}, VerifiedChains: chains}, hex.EncodeToString(pin[:])
	}
	scoped, scopedPin := peer("scoped-proof", apiruntime.ScopedVaultProofCaller, 6901)
	deployment, deploymentPin := peer("deployment-proof", apiruntime.DeploymentVaultProofCaller, 6902)
	wrongKey, _ := peer("other-scoped-proof", apiruntime.ScopedVaultProofCaller, 6903)
	proxy, _ := peer("proxy-proof", apiruntime.WorkloadObservationCaller, 6904)
	grant := func(caller, pin string, rules []vaultgrant.ACLProfile) deliveryReader {
		return deliveryReader{Caller: caller, SPKI: pin, Target: scope.Target, Account: app.AccountID, Application: app.ApplicationID,
			NamespaceUID: namespaceUID, ServiceAccountUID: serviceAccountUID, Proof: &scopedProofGrant{
				Project: app.ProjectID, Environment: environment, Component: component, ServiceAccountID: selection.row.ServiceAccountID,
				ClientID: check.ClientID, RuleDigests: []string{scopedProofRulesDigest(rules)},
			}}
	}
	cfg := Config{VaultProjectionAuthority: &VaultProjectionAuthorityConfig{ControllerProof: true},
		WorkloadObservations: &workloadObservationSettings{MaterialReaders: []deliveryReader{
			grant(apiruntime.ScopedVaultProofCaller, scopedPin, check.Required), grant(apiruntime.DeploymentVaultProofCaller, deploymentPin, nil),
		}}}
	readers, err := cfg.deliveryReaderGrants(scope)
	if err != nil {
		t.Fatal(err)
	}
	controller := infrastructureReconciler{readers: readers, workloads: &workloadFactReconciler{scope: scope, identity: identity},
		proof: &vaultProofController{installation: scope.Installation, load: func(vaultprojection.ProofCheck) (vaultprojection.Config, vaultprojection.NativeReader, func(), error) {
			return vaultprojection.Config{InstallationID: scope.Installation, ProfileDigest: check.Key.ProfileDigest,
				Endpoint:        vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, KVMount: "iori-kv", AuthMode: vaultkv.AuthProtectedOAuth},
				WorkloadClients: map[string]string{check.Key.SubjectID: check.ClientID}}, native, func() {}, nil
		}}}
	var identityNonce atomic.Pointer[string]
	api := &workloadObservationAPI{scope: scope, readers: readers, lifetime: t.Context(), slots: make(chan struct{}, 8),
		tasks: startInfrastructureAPI(t, func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
			var q infrastructureRequest
			if !decodeDatabaseOwnerPacket(raw, &q) {
				return nil, vaultprojection.ErrProjectionUnavailable
			}
			if q.Delivery != nil {
				nonce := q.Delivery.Request.Nonce
				if previous := identityNonce.Swap(&nonce); previous != nil && *previous == nonce {
					t.Error("reused the identity observation nonce")
				}
				identityChecks.Add(1)
			}
			return controller.reconcile(ctx, raw, confirm)
		})}
	if err := api.bindVaultProof(selection, scope.Cluster, selection.row.Audience, check.Key.ProfileDigest); err != nil {
		t.Fatal(err)
	}
	request := func(t *testing.T, state *tls.ConnectionState, edit func(*vaultProofRequest), status int, identityReads, policyReads int32) {
		t.Helper()
		q := vaultProofRequest{Version: 1, Nonce: workloadFactFixture().Nonce, ExpiresAt: time.Now().UTC().Add(workloadFactLifetime), Application: app,
			Check: check, SlotSHA256: vaultProofSlotDigest(scope.Cluster, scope.Target, environment, component, namespaceUID, serviceAccountUID)}
		if edit != nil {
			edit(&q)
		}
		raw, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, apiruntime.VaultProofPath, bytes.NewReader(raw))
		r.TLS, r.ProtoMajor, r.ProtoMinor = state, 2, 0
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		identityBefore, policyBefore := identityChecks.Load(), native.reads.Load()
		api.ServeHTTP(w, r)
		if got, identityDelta, policyDelta := w.Code, identityChecks.Load()-identityBefore, native.reads.Load()-policyBefore; got != status ||
			identityDelta != identityReads || policyDelta != policyReads {
			t.Fatalf("HTTP %d, %d identity checks, %d native reads; want %d, %d, %d", got, identityDelta, policyDelta, status, identityReads, policyReads)
		}
		if status == http.StatusOK {
			var result vaultProofResult
			if !decodeDatabaseOwnerPacket(w.Body.Bytes(), &result) || !result.matches(q, time.Now()) || result.Verdict != vaultprojection.ProofMatched {
				t.Fatalf("invalid proof result %s", w.Body.String())
			}
		}
	}
	request(t, scoped, nil, http.StatusOK, 2, 1)
	request(t, deployment, func(q *vaultProofRequest) { q.Check.Required = nil }, http.StatusOK, 2, 1)
	request(t, proxy, func(q *vaultProofRequest) { q.SlotSHA256 = [sha256.Size]byte{} }, http.StatusOK, 0, 1)
	request(t, proxy, nil, http.StatusBadRequest, 0, 0)
	request(t, deployment, nil, http.StatusForbidden, 0, 0)
	request(t, wrongKey, nil, http.StatusForbidden, 0, 0)
	request(t, scoped, func(q *vaultProofRequest) { q.Check.Required = nil }, http.StatusForbidden, 0, 0)
	request(t, scoped, func(q *vaultProofRequest) { q.Check.Key.ProfileDigest = "sha256:" + strings.Repeat("a", 64) }, http.StatusBadRequest, 0, 0)
	request(t, scoped, func(q *vaultProofRequest) { q.Check.ClientID = "soc1123456789abcdefg" }, http.StatusForbidden, 0, 0)
	request(t, scoped, func(q *vaultProofRequest) { q.Check.Key.SubjectID = "service_account:sva1123456789abcdefg" }, http.StatusForbidden, 0, 0)
	request(t, scoped, func(q *vaultProofRequest) {
		other := *app
		other.ProjectID = "prj1123456789abcdefg"
		q.Application = &other
	}, http.StatusForbidden, 0, 0)
	request(t, scoped, func(q *vaultProofRequest) {
		q.SlotSHA256 = vaultProofSlotDigest(scope.Cluster, scope.Target, environment, "other-component", namespaceUID, serviceAccountUID)
	}, http.StatusForbidden, 0, 0)
	staleAt.Store(identityChecks.Load() + 1)
	request(t, scoped, nil, http.StatusServiceUnavailable, 1, 0)
	staleAt.Store(identityChecks.Load() + 2)
	request(t, scoped, nil, http.StatusServiceUnavailable, 2, 1)
	api.readers = nil
	request(t, scoped, nil, http.StatusForbidden, 0, 0)
}
