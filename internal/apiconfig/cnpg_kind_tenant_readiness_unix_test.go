//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGKindReadyWaitsForTenantPKI(t *testing.T) {
	epoch := dbordereffect.CNPGNativeAuditCoverageEpoch{
		APIServer: dbordereffect.CNPGWriterGuardAPIServer{Origin: "https://172.18.0.2:6443", UID: "f0211060-f1f8-4916-8ff8-9f4878ad94f0", SPKISHA256: [32]byte{1}},
		Namespace: dbordereffect.NamespaceTarget{Scope: dborderowner.Scope{InstallationID: "iori-mvp"},
			Namespace: "prt-cnpg", ClusterID: "iori-kind", NamespaceUID: "7ed4fa7f-afd7-4799-9893-79d6fea91993"},
		ConfigurationSHA256: [32]byte{2},
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Minute)
	window, err := dbordereffect.OpenCNPGKindAuditWindow(t.Context(), epoch, path, func(context.Context) (dbordereffect.CNPGKindAuditSample, error) {
		return dbordereffect.CNPGKindAuditSample{Epoch: epoch, ProcessStart: start}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer window.Close()
	root := []byte("public validation fixture")
	issuerSpec := json.RawMessage(`{"vault":{"path":"pki-iori-postgres/sign/iori-cnpg-tenant-server","server":"https://openbao.prt-openbao.svc.cluster.local:8200"}}`)
	pins := cnpgKindTenantPKI{ca: sha256.Sum256(root), issuerSpec: sha256.Sum256(issuerSpec)}
	metadata := func(name, uid string) map[string]any {
		return map[string]any{"name": name, "namespace": "prt-cnpg", "uid": uid, "resourceVersion": "10"}
	}
	caMeta := metadata(cnpgKindTenantCAName, "26bc07e1-7404-4244-8f6f-694e8b860976")
	caMeta["labels"] = map[string]string{"app.kubernetes.io/managed-by": "openbao-platform-controller"}
	caDocument := map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": caMeta, "immutable": true,
		"data": map[string][]byte{"ca.crt": root}}
	issuerMeta := metadata(tenantCertificateIssuer, "7544fe6a-d93c-4ac6-adf7-d83d43c150c9")
	issuerMeta["annotations"] = map[string]string{"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"}
	issuerMeta["generation"] = 2
	status := map[string]any{"type": "Ready", "status": "True", "observedGeneration": 1}
	issuerDocument := map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Issuer", "metadata": issuerMeta, "spec": issuerSpec,
		"status": map[string]any{"conditions": []map[string]any{status}}}
	documents := map[string]any{}
	peer := &cnpgKindAuditPeer{epoch: epoch, readToken: func(context.Context) (string, error) { return "header.payload.signature", nil },
		client: &http.Client{Transport: kindControlPlaneRoundTrip(func(req *http.Request) (*http.Response, error) {
			if (req.URL.Path != cnpgKindTenantCAPath && req.URL.Path != cnpgKindTenantIssuerPath) || req.Method != http.MethodGet || req.URL.RawQuery != "" {
				t.Fatalf("unexpected bootstrap request: %s %s", req.Method, req.URL.Path)
			}
			document, ok := documents[req.URL.Path]
			code := http.StatusOK
			if !ok {
				code = http.StatusNotFound
			}
			body, err := json.Marshal(document)
			return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(bytes.NewReader(body))}, err
		})}}
	authority := &cnpgAuditCutAuthority{kind: window, publication: confirmedAuditPublicationFixture(), kindReady: func(ctx context.Context) bool { return peer.tenantPKIReady(ctx, pins) }}
	probe := func(path string, code int) {
		t.Helper()
		rec := httptest.NewRecorder()
		authority.serveOps(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != code {
			t.Fatalf("%s returned %d, want %d", path, rec.Code, code)
		}
	}
	probe("/readyz", http.StatusServiceUnavailable)
	probe("/livez", http.StatusNoContent)
	documents[cnpgKindTenantCAPath] = caDocument
	probe("/readyz", http.StatusServiceUnavailable)
	documents[cnpgKindTenantIssuerPath] = issuerDocument
	probe("/readyz", http.StatusServiceUnavailable)
	status["observedGeneration"] = 2
	probe("/readyz", http.StatusNoContent)
	status["status"] = "False"
	probe("/readyz", http.StatusServiceUnavailable)
	status["status"] = "True"
	issuerDocument["spec"] = json.RawMessage(`{"vault":{"path":"foreign"}}`)
	probe("/readyz", http.StatusServiceUnavailable)
	issuerDocument["spec"] = issuerSpec
	caDocument["data"] = map[string][]byte{"ca.crt": []byte("a different root")}
	probe("/readyz", http.StatusServiceUnavailable)
	caDocument["data"] = map[string][]byte{"ca.crt": root, "tls.key": []byte("synthetic extra value")}
	probe("/readyz", http.StatusServiceUnavailable)
}
