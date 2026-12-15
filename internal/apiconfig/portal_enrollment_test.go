//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortalEnrollmentResumesASealedReceiptWithoutBootstrapMaterial(t *testing.T) {
	const clientID = "oic-00000000000000000"
	var cfg portalEnrollmentConfig
	cfg.Version = 1
	cfg.InstallationID = "iori-mvp"
	cfg.ClientName = "iori-mvp-portal"
	cfg.PortalOrigin = "https://portal.test"
	cfg.Issuer = "https://kaname.test"
	cfg.Audience = "https://iori.test"
	cfg.Kubernetes.Namespace = "prt-iori"
	cfg.Kubernetes.Secret = "iori-portal-oauth"
	cfg.Kubernetes.Release = "iori-portal-enrollment"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/prt-iori/secrets/iori-portal-oauth" ||
			r.Header.Get("Authorization") != "Bearer fixture-enrollment-token" {
			t.Error("unexpected request to read a sealed enrollment")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": true,
			"metadata": map[string]any{
				"name": cfg.Kubernetes.Secret, "namespace": cfg.Kubernetes.Namespace,
				"uid": "3372e65e-54e6-4f70-a021-911346fc4860", "resourceVersion": "3",
				"labels": map[string]string{
					"app.kubernetes.io/managed-by": "Helm", "iori.pro-robotech.io/installation-id": cfg.InstallationID,
					"iori.pro-robotech.io/portal-client-ready": "true",
				},
				"annotations": map[string]string{
					"meta.helm.sh/release-name": cfg.Kubernetes.Release, "meta.helm.sh/release-namespace": cfg.Kubernetes.Namespace,
					"iori.pro-robotech.io/portal-client-name": cfg.ClientName, "iori.pro-robotech.io/kaname-issuer": cfg.Issuer,
					"iori.pro-robotech.io/kaname-audience": cfg.Audience, "iori.pro-robotech.io/portal-oauth-callback": cfg.PortalOrigin + "/cli/v1/oauth/callback",
					"iori.pro-robotech.io/portal-enrollment-attempt": strings.Repeat("0", 32),
					"iori.pro-robotech.io/portal-client-resource-id": "ic-00000000000000000",
				},
			},
			"data": map[string][]byte{"client-id": []byte(clientID), "oauth-client-secret": []byte(strings.Repeat("A", 43))},
		})
	}))
	defer server.Close()
	dir := protectedFixtureDir(t)
	cfg.Kubernetes.Origin = server.URL
	cfg.Kubernetes.CAFile = writeFile(t, dir, "kube-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o644)
	cfg.Kubernetes.TokenFile = writeFile(t, dir, "token", []byte("fixture-enrollment-token"), 0o600)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, dir, "config.json", raw, 0o600)
	receipt := filepath.Join(dir, "receipt")
	if err := EnrollPortalClient(t.Context(), path, receipt); err != nil {
		t.Fatal(err)
	}
	observed, err := os.ReadFile(receipt)
	if err != nil || string(observed) != clientID {
		t.Fatal("the deployment did not retain the confirmed public ID")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	unavailable := filepath.Join(dir, "canceled")
	if err := EnrollPortalClient(canceled, path, unavailable); err == nil {
		t.Fatal("canceled enrollment became ready")
	}
	if _, err := os.Stat(unavailable); !os.IsNotExist(err) {
		t.Fatal("canceled enrollment wrote a readiness receipt")
	}
}
