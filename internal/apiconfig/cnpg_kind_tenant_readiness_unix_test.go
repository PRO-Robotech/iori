//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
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
	path := filepath.Join(protectedFixtureDir(t), "events.jsonl")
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
	initial, err := window.Start()
	if err != nil {
		t.Fatal(err)
	}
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
	var requests atomic.Int32
	peer := &cnpgKindAuditPeer{epoch: epoch, readToken: func(context.Context) (string, error) { return "header.payload.signature", nil },
		client: &http.Client{Transport: kindControlPlaneRoundTrip(func(req *http.Request) (*http.Response, error) {
			requests.Add(1)
			if (req.URL.Path != cnpgKindTenantCAPath && req.URL.Path != cnpgKindTenantIssuerPath) || req.Method != http.MethodGet || req.URL.RawQuery != "" {
				t.Errorf("unexpected bootstrap request: %s %s", req.Method, req.URL.Path)
				return nil, errors.New("unexpected bootstrap request")
			}
			if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > cnpgPublicationBudget {
				t.Error("tenant PKI request has no controller budget")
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
	records := &auditPublicationFixture{server: "server"}
	publication := newCNPGKindPublication(records, cnpgKindAuditBootstrap{}, window.Start, initial,
		map[string]string{"approval.ed25519": "approval"}, "server", func(ctx context.Context) bool {
			return peer.tenantPKIReady(ctx, pins)
		})
	authority := &cnpgAuditCutAuthority{kind: window}
	probe := func(path string, code int) {
		t.Helper()
		rec := httptest.NewRecorder()
		authority.serveOps(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != code {
			t.Errorf("%s returned %d, want %d", path, rec.Code, code)
		}
	}
	probeBoth := func(readyCode int) {
		t.Helper()
		before := requests.Load()
		probe("/readyz", readyCode)
		probe("/livez", http.StatusNoContent)
		if reads := requests.Load() - before; reads != 0 {
			t.Errorf("health probes issued %d tenant PKI requests", reads)
		}
	}
	reconcile := func(wantDelay time.Duration, wantReads int32, readyCode int) {
		t.Helper()
		before := requests.Load()
		beforeSeals := records.reconciles.Load()
		if delay := publication.step(t.Context()); delay != wantDelay {
			t.Errorf("controller wait %s, want %s", delay, wantDelay)
		}
		if reads := requests.Load() - before; reads != wantReads {
			t.Errorf("controller issued %d tenant PKI requests, want %d", reads, wantReads)
		}
		if !authority.publicationReady() || records.reconciles.Load() != beforeSeals+1 {
			t.Error("tenant PKI affected epoch publication")
		}
		probeBoth(readyCode)
	}

	probeBoth(http.StatusServiceUnavailable)
	authority.publication = publication
	probeBoth(http.StatusServiceUnavailable)
	reconcile(cnpgPublicationRetry, 1, http.StatusServiceUnavailable)
	documents[cnpgKindTenantCAPath] = caDocument
	probeBoth(http.StatusServiceUnavailable)
	reconcile(cnpgPublicationRetry, 2, http.StatusServiceUnavailable)
	documents[cnpgKindTenantIssuerPath] = issuerDocument
	reconcile(cnpgPublicationRetry, 2, http.StatusServiceUnavailable)
	status["observedGeneration"] = 2
	probeBoth(http.StatusServiceUnavailable)
	reconcile(cnpgPublicationPeriod, 2, http.StatusNoContent)

	before := requests.Load()
	var probes sync.WaitGroup
	for range 16 {
		probes.Go(func() { probeBoth(http.StatusNoContent) })
	}
	probes.Wait()
	if reads := requests.Load() - before; reads != 0 {
		t.Errorf("concurrent health probes issued %d tenant PKI requests", reads)
	}

	status["status"] = "False"
	probeBoth(http.StatusNoContent)
	reconcile(cnpgPublicationRetry, 2, http.StatusServiceUnavailable)
	enrollmentRead := false
	reader := &cnpgKindReader{audit: authority, load: func() (map[string]string, error) {
		enrollmentRead = true
		return nil, dborderowner.ErrUnavailable
	}}
	response := httptest.NewRecorder()
	reader.ServeHTTP(response, httptest.NewRequest(http.MethodPost, assignmentCNPGMaterialPath, nil))
	if !enrollmentRead || response.Code != http.StatusForbidden {
		t.Errorf("audit reader could not reach its peer authorization check: %d", response.Code)
	}

	status["status"] = "True"
	probeBoth(http.StatusServiceUnavailable)
	reconcile(cnpgPublicationPeriod, 2, http.StatusNoContent)
	issuerDocument["spec"] = json.RawMessage(`{"vault":{"path":"foreign"}}`)
	reconcile(cnpgPublicationRetry, 2, http.StatusServiceUnavailable)
	issuerDocument["spec"] = issuerSpec
	issuerUID := issuerMeta["uid"]
	issuerMeta["uid"] = "invalid"
	reconcile(cnpgPublicationRetry, 2, http.StatusServiceUnavailable)
	issuerMeta["uid"] = issuerUID
	caUID := caMeta["uid"]
	caMeta["uid"] = "invalid"
	reconcile(cnpgPublicationRetry, 1, http.StatusServiceUnavailable)
	caMeta["uid"] = caUID
	caDocument["data"] = map[string][]byte{"ca.crt": []byte("a different root")}
	reconcile(cnpgPublicationRetry, 1, http.StatusServiceUnavailable)
	caDocument["data"] = map[string][]byte{"ca.crt": root, "tls.key": []byte("synthetic extra value")}
	reconcile(cnpgPublicationRetry, 1, http.StatusServiceUnavailable)
	caDocument["data"] = map[string][]byte{"ca.crt": root}
	reconcile(cnpgPublicationPeriod, 2, http.StatusNoContent)

	publication.tenantPKI.Store(&cnpgPublicationObservation{validUntil: time.Now()})
	probeBoth(http.StatusServiceUnavailable)
	if !authority.publicationReady() {
		t.Error("tenant PKI expiration invalidated the epoch")
	}
}
