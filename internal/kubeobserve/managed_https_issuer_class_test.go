// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestManagedHTTPSIssuerReadsOnlyTheInstalledPlatformClassAndRequester(t *testing.T) {
	const classPath = "/apis/gateway.networking.k8s.io/v1/gatewayclasses/envoy"
	const accountPath = "/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"
	const classUID = "44112233-4455-4677-8899-aabbccddee77"
	const accountUID = "55112233-4455-4677-8899-aabbccddee77"
	class := func() map[string]any {
		return map[string]any{
			"kind": "GatewayClass", "apiVersion": "gateway.networking.k8s.io/v1",
			"metadata": map[string]any{
				"name": "envoy", "uid": classUID, "resourceVersion": "27", "generation": 4,
				"labels":      map[string]any{"app.kubernetes.io/managed-by": "Helm"},
				"annotations": map[string]any{"meta.helm.sh/release-name": "envoy", "meta.helm.sh/release-namespace": "prt-envoy"},
			},
			"spec": map[string]any{
				"controllerName": "gateway.envoyproxy.io/prt-envoy",
				"parametersRef":  map[string]any{"group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": "default-merge", "namespace": "prt-envoy"},
			},
			"status": map[string]any{"conditions": []map[string]any{{"type": "Accepted", "status": "True", "reason": "Accepted", "observedGeneration": 4}}},
		}
	}
	for _, tc := range []struct {
		name        string
		edit        func(map[string]any)
		account     string
		status      int
		valid       bool
		accountRead bool
	}{
		{name: "current Helm-owned class", valid: true, accountRead: true},
		{name: "CRD absent", status: http.StatusNotFound},
		{name: "class pending", edit: func(class map[string]any) { delete(class, "status") }},
		{name: "class UID malformed", edit: func(class map[string]any) { class["metadata"].(map[string]any)["uid"] = "invalid" }},
		{name: "wrong class name", edit: func(class map[string]any) { class["metadata"].(map[string]any)["name"] = "foreign" }},
		{name: "foreign release", edit: func(class map[string]any) {
			class["metadata"].(map[string]any)["annotations"].(map[string]any)["meta.helm.sh/release-name"] = "foreign"
		}},
		{name: "wrong controller", edit: func(class map[string]any) {
			class["spec"].(map[string]any)["controllerName"] = "other.example/controller"
		}},
		{name: "wrong parameters", edit: func(class map[string]any) { delete(class["spec"].(map[string]any), "parametersRef") }},
		{name: "class terminating", edit: func(class map[string]any) {
			class["metadata"].(map[string]any)["deletionTimestamp"] = time.Now()
		}},
		{name: "stale acceptance", edit: func(class map[string]any) {
			class["metadata"].(map[string]any)["generation"] = 5
		}},
		{name: "replaced cert-manager ServiceAccount", account: classUID, accountRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			object := class()
			if tc.edit != nil {
				tc.edit(object)
			}
			requests := make(chan string, 3)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture-issuer" {
					t.Error("unexpected Kubernetes request")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				requests <- r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case classPath:
					if tc.status != 0 {
						w.WriteHeader(tc.status)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": http.StatusNotFound,
						})
						return
					}
					_ = json.NewEncoder(w).Encode(object)
				case accountPath:
					active := tc.account
					if active == "" {
						active = accountUID
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"kind": "ServiceAccount", "apiVersion": "v1",
						"metadata": map[string]any{"namespace": "prt-cert-manager", "name": "cert-manager", "uid": active, "resourceVersion": "22"},
					})
				default:
					t.Error("unexpected Kubernetes resource")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			observer, err := NewManagedHTTPSObserver(RouteReferenceReaderConfig{
				Origin: server.URL, RootCAs: roots, Credentials: func(context.Context) (string, error) { return "fixture-issuer", nil },
				Timeout: time.Second,
			}, roots)
			if err != nil {
				t.Fatal(err)
			}
			defer observer.Close()
			actual, err := observer.ReadManagedHTTPSIssuerClass(t.Context(), RouteReferenceObject{Namespace: "prt-cert-manager", Name: "cert-manager", UID: accountUID})
			if (err == nil) != tc.valid || (tc.valid && actual != (RouteReferenceObject{Name: "envoy", UID: classUID})) {
				t.Fatalf("unexpected live class result: %#v %v", actual, err)
			}
			if len(requests) == 0 || <-requests != classPath {
				t.Fatal("class discovery did not use the exact named GET")
			}
			if tc.accountRead && (len(requests) != 1 || <-requests != accountPath) || !tc.accountRead && len(requests) != 0 {
				t.Fatal("unexpected cert-manager identity request")
			}
		})
	}
}
