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
		name, existing string
		open, wrongWAL bool
		puts           int32
		err            error
	}{
		{"read-only API waits", "closed", false, false, 0, ErrDatabaseClientsClosed},
		{"proxy recovers lost update response", "closed", true, false, 1, nil},
		{"proxy restart reads committed policy", "open", true, false, 0, nil},
		{"API observes open policy", "open", false, false, 0, nil},
		{"active generation for another intake", "closed", true, true, 0, ErrUnavailable},
		{"unsafe policy fails closed", "bad", true, false, 0, ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := KindDatabaseClientsConfig{
				ClusterName: "iori-postgres", IntakeIdentity: intake,
				Clients: fullKindDatabaseClients(),
			}
			closed, opened := binding.policySpecs()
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
					writeJSON(w, publishedKindWALFixture("wal-opened", id))
				case "/apis/networking.k8s.io/v1/namespaces/prt-iori/networkpolicies/iori-postgres-clients":
					spec, version := closed, "policy-original"
					if tc.existing == "open" || puts.Load() > 0 {
						spec, version = opened, "policy-opened"
					}
					if tc.existing == "bad" {
						spec = json.RawMessage(`{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{}]}`)
					}
					if r.Method == http.MethodPut {
						var update walGenesisResource
						if json.NewDecoder(r.Body).Decode(&update) != nil ||
							!sameGenesisJSON(update.Spec, string(opened)) ||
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
			err := EnsureKindDatabaseClients(t.Context(), binding, tc.open)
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

func TestKindDatabaseClientLabels(t *testing.T) {
	combined := fullKindDatabaseClients()
	eighth := map[string]string{"app.kubernetes.io/name": "eighth", "app.kubernetes.io/instance": "eighth"}
	for _, tc := range []struct {
		name    string
		clients []map[string]string
		want    bool
	}{
		{"all seven installed clients", combined, true},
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
