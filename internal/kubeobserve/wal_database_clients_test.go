// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestEnsureKindDatabaseClients(t *testing.T) {
	intake := strings.Repeat("a", 64)
	const closedVersion = "wal-original"
	for _, tc := range []struct {
		name, existing                  string
		controller, wrongWAL, withdrawn bool
		puts                            int32
		err                             error
	}{
		{name: "read-only API waits", existing: "closed", err: ErrDatabaseClientsClosed},
		{name: "controller recovers lost update response", existing: "closed", controller: true, puts: 1},
		{name: "controller restart reads committed policy", existing: "open", controller: true},
		{name: "API observes open policy", existing: "open"},
		{name: "active generation for another intake", existing: "closed", controller: true, wrongWAL: true, err: ErrUnavailable},
		{name: "unsafe policy fails closed", existing: "bad", controller: true, err: ErrInvalidResponse},
		{name: "controller closes after confirmed withdrawal", existing: "open", controller: true, withdrawn: true, puts: 1, err: ErrKindWALWithdrawn},
		{name: "controller observes already withdrawn policy", existing: "closed", controller: true, withdrawn: true, err: ErrKindWALWithdrawn},
		{name: "withdrawal from another intake cannot trigger a write", existing: "open", controller: true, withdrawn: true, wrongWAL: true, err: ErrUnavailable},
		{name: "withdrawal forbids even a previously authorized migration", existing: "open", withdrawn: true, err: ErrKindWALWithdrawn},
		{name: "controller refuses unexpected policy during withdrawal", existing: "bad", controller: true, withdrawn: true, err: ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := KindDatabaseClientsConfig{
				ClusterName: "iori-postgres", IntakeIdentity: intake,
				Clients: fullKindDatabaseClients(),
			}
			closed, opened := binding.policySpecs()
			desired := opened
			if tc.withdrawn {
				desired = closed
			}
			var puts atomic.Int32
			_, transport := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-reader" {
					t.Error("missing pinned Kubernetes credential")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				switch r.URL.Path {
				case "/apis/iori.pro-robotech.io/v1alpha1/namespaces/prt-iori/waladmissions/iori-mvp":
					id := intake
					if tc.wrongWAL {
						id = strings.Repeat("b", 64)
					}
					if tc.withdrawn {
						writeJSON(w, `{"apiVersion":"iori.pro-robotech.io/v1alpha1","kind":"WALAdmission",
							"metadata":{"namespace":"prt-iori","name":"iori-mvp","uid":"`+walBootstrapUID+`","resourceVersion":"wal-closed","generation":3},
							"spec":{"version":1,"installationId":"iori-mvp","profile":"kind-single-node","generation":"1","active":false,
							"genesisIntakeIdentity":"`+id+`"}}`)
					} else {
						writeJSON(w, publishedKindWALFixture("wal-opened", id))
					}
				case "/apis/networking.k8s.io/v1/namespaces/prt-iori/networkpolicies/iori-postgres-clients":
					spec, version := closed, "policy-original"
					if tc.existing == "open" {
						spec = opened
					}
					if puts.Load() > 0 {
						spec, version = desired, "policy-updated"
					}
					if tc.existing == "bad" {
						spec = json.RawMessage(`{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{}]}`)
					}
					if r.Method == http.MethodPut {
						var update walGenesisResource
						if json.NewDecoder(r.Body).Decode(&update) != nil ||
							!sameGenesisJSON(update.Spec, string(desired)) ||
							!strings.Contains(string(update.Metadata), `"resourceVersion":"policy-original"`) {
							t.Error("incorrect compare-and-swap request")
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						puts.Add(1)
						w.WriteHeader(http.StatusGatewayTimeout)
						return
					}
					if r.Method != http.MethodGet {
						t.Errorf("unexpected method %s", r.Method)
					}
					writeJSON(w, `{"kind":"NetworkPolicy","apiVersion":"networking.k8s.io/v1","metadata":{`+
						`"name":"iori-postgres-clients","namespace":"prt-iori","uid":"`+walBootstrapUID+`",`+
						`"resourceVersion":"`+version+`","creationTimestamp":"2026-11-03T00:00:00Z",`+
						`"labels":{"app.kubernetes.io/managed-by":"Helm"},`+
						`"annotations":{"meta.helm.sh/release-name":"iori","meta.helm.sh/release-namespace":"prt-iori",`+
						`"iori.pro-robotech.io/wal-genesis-intake":"`+intake+`"}},"spec":`+string(spec)+"}")
				default:
					t.Errorf("unexpected Kubernetes path %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}, nil)
			binding.Admission = WALAdmissionConfig{
				Origin: transport.Origin, RootCAs: transport.RootCAs, Credentials: transport.Credentials, Timeout: transport.Timeout,
				Namespace: "prt-iori", Name: "iori-mvp", InstallationID: "iori-mvp", UID: walBootstrapUID,
				Profile: walauthority.ProfileKindSingleNode,
			}
			binding.Closed = ClosedWALBootstrap{
				Namespace: "prt-iori", Name: "iori-mvp", InstallationID: "iori-mvp", UID: walBootstrapUID,
				Profile: walauthority.ProfileKindSingleNode, ResourceVersion: closedVersion, Generation: "0",
			}
			err := EnsureKindDatabaseClients(t.Context(), binding, tc.controller)
			if puts.Load() != tc.puts || !errors.Is(err, tc.err) {
				t.Fatalf("policy result = %v with %d updates; want %v with %d updates", err, puts.Load(), tc.err, tc.puts)
			}
		})
	}
}

func fullKindDatabaseClients() []map[string]string {
	return []map[string]string{
		{"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"},
		{"app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller"},
		{"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy", "iori.pro-robotech.io/vault-route": "true"},
		{"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy", "iori.pro-robotech.io/workload-fence-readback": "true"},
		{"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy", "iori.pro-robotech.io/workload-guard": "true"},
		{"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy", "iori.pro-robotech.io/vault-projection-proof": "true"},
		{"app.kubernetes.io/name": "iori-acl-controller", "app.kubernetes.io/instance": "iori-acl-controller",
			"app.kubernetes.io/component": "vault-projection-reconcile"},
	}
}

func TestQualificationCaptureSQLPeerRemainsClosedUntilWALPublication(t *testing.T) {
	cfg := KindDatabaseClientsConfig{ClusterName: "iori-postgres", Clients: fullKindDatabaseClients(), QualificationCapture: true}
	if err := EnsureKindDatabaseClients(t.Context(), cfg, true); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("non-unified capture policy returned %v", err)
	}
	closed, opened := cfg.policySpecs()
	cfg.QualificationCapture = false
	plainClosed, plainOpened := cfg.policySpecs()
	if string(closed) != string(plainClosed) || string(opened) == string(plainOpened) {
		t.Fatal("capture must extend only the published policy")
	}
	var policy struct {
		Ingress []struct {
			From []json.RawMessage `json:"from"`
		} `json:"ingress"`
	}
	if err := json.Unmarshal(opened, &policy); err != nil || len(policy.Ingress) != 1 || len(policy.Ingress[0].From) != len(cfg.Clients)+1 {
		t.Fatalf("invalid published peer list: %v", err)
	}
	const wanted = `{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-cnpg"}},"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"cnpg","app.kubernetes.io/name":"iori-cnpg-qualification-capture"}}}`
	if got := policy.Ingress[0].From[len(cfg.Clients)]; !sameGenesisJSON(got, wanted) {
		t.Fatalf("capture peer %s does not bind both selectors", got)
	}
}

func TestMigrationIssuerSQLRequiresPinnedNamespaceAndPublishedWAL(t *testing.T) {
	for _, capture := range []bool{false, true} {
		cfg := KindDatabaseClientsConfig{ClusterName: "iori-postgres", Clients: fullKindDatabaseClients(), QualificationCapture: capture}
		closed, plain := cfg.policySpecs()
		cfg.MigrationIssuer = true
		if err := EnsureKindDatabaseClients(t.Context(), cfg, true); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("unbound issuer: %v", err)
		}
		unchanged, extended := cfg.policySpecs()
		if string(closed) != string(unchanged) {
			t.Fatal("issuer changed closed policy")
		}
		peers := func(data []byte) []json.RawMessage {
			t.Helper()
			var doc struct {
				Ingress []struct {
					From []json.RawMessage `json:"from"`
				} `json:"ingress"`
			}
			if err := json.Unmarshal(data, &doc); err != nil || len(doc.Ingress) != 1 {
				t.Fatal("invalid ingress", err)
			}
			return doc.Ingress[0].From
		}
		before, after := peers(plain), peers(extended)
		if len(after) != len(before)+1 {
			t.Fatal("expected one new SQL peer")
		}
		for i, peer := range before {
			if !sameGenesisJSON(after[i], string(peer)) {
				t.Fatalf("existing peer %d changed", i)
			}
		}
		const wanted = `{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-openbao"}},"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"openbao-platform-controller","app.kubernetes.io/name":"openbao-platform-controller"}}}`
		if !sameGenesisJSON(after[len(before)], wanted) {
			t.Fatal("unexpected issuer peer")
		}
	}
}

func TestKindDatabaseClientLabels(t *testing.T) {
	combined := fullKindDatabaseClients()
	signer := map[string]string{"app.kubernetes.io/name": "iori-openbao-binding-lease", "app.kubernetes.io/instance": "iori"}
	foreign := map[string]string{"app.kubernetes.io/name": "iori-openbao-binding-lease", "app.kubernetes.io/instance": "other"}
	eighth := map[string]string{"app.kubernetes.io/name": "eighth", "app.kubernetes.io/instance": "eighth"}
	for _, tc := range []struct {
		name    string
		clients []map[string]string
		want    bool
	}{
		{"all seven installed clients", combined, true},
		{"exact lease after all clients", append(fullKindDatabaseClients(), signer), true},
		{"lease in a smaller installation", []map[string]string{combined[0], signer}, true},
		{"unrelated release", []map[string]string{combined[0], foreign}, false},
		{"lease duplicated", []map[string]string{combined[0], signer, signer}, false},
		{"signer alone", []map[string]string{signer}, false},
		{"eight ordinary clients and signer", append(fullKindDatabaseClients(), eighth, signer), false},
		{"eight distinct clients", append(fullKindDatabaseClients(), eighth), false},
		{"duplicate client within the limit", []map[string]string{combined[0], combined[1], combined[1]}, false},
		{"missing API selector", combined[1:], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validKindDatabaseClientLabels(tc.clients); got != tc.want {
				t.Fatalf("validKindDatabaseClientLabels = %t, want %t", got, tc.want)
			}
		})
	}
}
