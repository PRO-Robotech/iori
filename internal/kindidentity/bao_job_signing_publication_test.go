// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReconcileNativeJobSigningPublicationSealsOnlyTheObservedPublicKey(t *testing.T) {
	const uid = "2c538c72-6c49-422e-854e-45277ddb873e"
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	for _, tc := range []struct {
		name             string
		version          int
		foreign, replace bool
		wantPatches      int32
		wantError        bool
	}{
		{name: "first and repeated reconciliation", version: 1, wantPatches: 1},
		{name: "different public material", version: 1, foreign: true, wantError: true},
		{name: "lost reply with replaced ConfigMap", version: 1, replace: true, wantPatches: 1, wantError: true},
		{name: "unexpected OpenBao version", version: 2, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patches, observations atomic.Int32
			_, _, path := publicTrustTarget(nativeJobSigningMap)
			kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer auditor-test" {
					t.Error("public Job reconciliation reached an unexpected Kubernetes endpoint")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.Method {
				case http.MethodGet:
					record := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{
						"name": nativeJobSigningMap, "namespace": "prt-openbao", "uid": uid, "resourceVersion": "11",
						"labels": map[string]string{"app.kubernetes.io/managed-by": "Helm"}, "annotations": map[string]string{
							"meta.helm.sh/release-name": "openbao", "meta.helm.sh/release-namespace": "prt-openbao"}}}
					meta := record["metadata"].(map[string]any)
					if tc.foreign {
						record["immutable"], record["data"] = true, map[string]string{nativeJobSigningPublic: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32)))}
					} else if patches.Load() != 0 {
						record["immutable"], record["data"], meta["resourceVersion"] = true, map[string]string{nativeJobSigningPublic: key}, "12"
						if tc.replace {
							meta["uid"] = "00672efb-16c5-442b-be77-6bc7f4168fb3"
						}
					}
					_ = json.NewEncoder(w).Encode(record)
				case http.MethodPatch:
					var body struct {
						Metadata  map[string]string `json:"metadata"`
						Immutable bool              `json:"immutable"`
						Data      map[string]string `json:"data"`
					}
					if r.Header.Get("Content-Type") != "application/merge-patch+json" || json.NewDecoder(r.Body).Decode(&body) != nil ||
						body.Metadata["uid"] != uid || body.Metadata["resourceVersion"] != "11" || !body.Immutable ||
						len(body.Data) != 1 || body.Data[nativeJobSigningPublic] != key {
						t.Error("publisher did not seal the exact observed public key")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					patches.Add(1)
					// The patch can commit even when the client sees an error.
					w.WriteHeader(http.StatusInternalServerError)
				default:
					t.Error("publisher attempted an unexpected Kubernetes method")
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			defer kube.Close()
			origin, _ := url.Parse(kube.URL)
			api := &kubernetesAPI{client: kube.Client(), origin: *origin, token: "auditor-test"}
			vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/"+nativeJobPublicPath || r.URL.RawQuery != "" || r.Method != http.MethodGet || r.Header.Get("X-Vault-Request") != "true" {
					t.Error("publisher attempted a nonpublic OpenBao route")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				observations.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]string{"value": key},
					"metadata": map[string]any{"version": tc.version, "destroyed": false, "deletion_time": ""}}})
			}))
			defer vault.Close()
			opener, _ := url.Parse(vault.URL)
			client := &http.Client{Transport: jobPublicRoundTrip(func(r *http.Request) (*http.Response, error) {
				request := r.Clone(r.Context())
				request.URL.Host = opener.Host
				return http.DefaultTransport.RoundTrip(request)
			})}
			err := reconcileNativeJobSigningPublication(t.Context(), api, testAuditSession(client))
			if tc.wantError != (err != nil) || patches.Load() != tc.wantPatches || observations.Load() != 1 {
				t.Fatalf("public reconciliation yielded err=%v patches=%d OpenBao reads=%d", err, patches.Load(), observations.Load())
			}
			if !tc.wantError {
				if err := reconcileNativeJobSigningPublication(t.Context(), api, testAuditSession(client)); err != nil || patches.Load() != 1 || observations.Load() != 2 {
					t.Fatalf("exact replay did not recheck the public key or patched again: %v", err)
				}
			}
		})
	}
}

type jobPublicRoundTrip func(*http.Request) (*http.Response, error)

func (f jobPublicRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
