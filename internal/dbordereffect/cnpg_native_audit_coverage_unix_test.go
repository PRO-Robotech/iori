//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/testfs"
)

func TestCNPGNativeAuditCoverageReconcilesBothSinks(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	if err := f.coverage.Arm(f.webhook, f.start); err != dborderowner.ErrDenied {
		t.Fatalf("webhook armed the lifecycle boundary: %v", err)
	}
	f.arm(t)
	opening, completed := f.events()
	competitorOpening, competitorCompleted := f.competitorEvents()
	// The log sink runs before the webhook sink. Concurrent requests can
	// therefore arrive at the webhook in a different order from the file.
	for _, event := range []map[string]any{competitorOpening, opening, competitorCompleted, completed, completed} {
		f.deliver(t, event, http.StatusOK)
	}
	raw := f.write(t, opening, competitorOpening, completed, competitorCompleted)
	barrier := f.barrier(4)
	if _, err := f.coverage.VerifyPrefix(t.Context(), f.webhook, barrier); err != dborderowner.ErrDenied {
		t.Fatalf("webhook established the lifecycle barrier: %v", err)
	}
	prefix, err := f.coverage.VerifyPrefix(t.Context(), f.boundary, barrier)
	if err != nil {
		t.Fatal(err)
	}
	query := CNPGNativeAuditCutQuery{APIServer: f.start.Epoch.APIServer, Challenge: barrier.Challenge, Qualification: f.query}
	cut, err := prefix.NativeCut(query)
	if err != nil || cut.Query != query || cut.PrefixBytes != len(raw) || cut.PrefixSHA256 != sha256.Sum256(raw) ||
		!cut.CoveredFrom.Equal(f.start.DrainedAt) || !cut.CoveredThrough.Equal(barrier.DrainedAt) {
		t.Fatalf("incorrect complete audit cut: %+v, %v", cut, err)
	}
	createQuery := CNPGNativeAuditCutQuery{APIServer: f.start.Epoch.APIServer, Challenge: barrier.Challenge,
		Create: CNPGCreateAuditQuery{Target: f.query.Target, WebhookName: "guard.fixture.test", AdmissionUID: uid(1076), CNPGAttemptID: uid(1077)}}
	createCut, err := prefix.NativeCut(createQuery)
	if err != nil || createCut.Query != createQuery || createCut.PrefixSHA256 != cut.PrefixSHA256 {
		t.Fatalf("incorrect CREATE cut: %+v, %v", createCut, err)
	}
	query.Challenge = uid(1071)
	if _, err := prefix.NativeCut(query); err != dborderowner.ErrDenied {
		t.Fatalf("reused barrier for a different challenge: %v", err)
	}
	guardQuery := CNPGWriterGuardAuditCutQuery{
		CNPGWriterGuardProbeAuditQuery: CNPGWriterGuardProbeAuditQuery{APIServer: f.start.Epoch.APIServer, CNPGQualificationAuditQuery: f.query},
		Challenge:                      barrier.Challenge,
	}
	guardQuery.Target.NamespaceTarget = f.start.Epoch.Namespace
	guardQuery.RequestURI = CNPGWriterGuardProbeRequestURI(guardQuery.Target, uid(1072))
	guardCut, err := prefix.WriterGuardCut(guardQuery)
	if err != nil || guardCut.Query != guardQuery || guardCut.PrefixSHA256 != cut.PrefixSHA256 {
		t.Fatalf("incorrect writer-guard cut: %+v, %v", guardCut, err)
	}
}

func TestCNPGNativeAuditCoverageRejectsIncompleteEpoch(t *testing.T) {
	for _, name := range []string{"both sinks missed a request", "missing from file", "pending request", "unexposed file stage",
		"partial line", "replacement", "rotation", "sink error", "strict rejection", "continuity fault", "missing metrics",
		"foreign process epoch", "foreign audit configuration", "event after barrier", "stale barrier"} {
		t.Run(name, func(t *testing.T) {
			f := newCNPGNativeAuditCoverageFixture(t)
			f.arm(t)
			opening, completed := f.events()
			competitorOpening, competitorCompleted := f.competitorEvents()
			f.deliver(t, opening, http.StatusOK)
			f.deliver(t, completed, http.StatusOK)
			barrier := f.barrier(2)
			raw := f.write(t, opening, completed)
			switch name {
			case "both sinks missed a request":
				barrier.Metrics.Events = 4
			case "missing from file":
				barrier.Metrics.Events = 4
				f.deliver(t, competitorOpening, http.StatusOK)
				f.deliver(t, competitorCompleted, http.StatusOK)
			case "pending request":
				barrier.Metrics.Events = 3
				f.deliver(t, competitorOpening, http.StatusOK)
				f.write(t, opening, completed, competitorOpening)
			case "unexposed file stage":
				f.write(t, opening, completed, competitorOpening)
			case "partial line":
				f.writeRaw(t, raw[:len(raw)-1])
			case "replacement":
				completed["annotations"] = map[string]string{"fixture": "altered"}
				f.write(t, opening, completed)
			case "rotation":
				if err := os.Rename(f.path, f.path+".old"); err != nil {
					t.Fatal(err)
				}
				f.writeRaw(t, raw)
			case "sink error":
				barrier.Metrics.SinkErrors = 1
			case "strict rejection":
				barrier.Metrics.RejectedRequests = 1
			case "continuity fault":
				barrier.Discontinuity = true
			case "missing metrics":
				barrier.Metrics = nil
			case "foreign process epoch":
				barrier.Epoch.APIServer.UID = uid(1073)
			case "foreign audit configuration":
				barrier.Epoch.ConfigurationSHA256 = sha256.Sum256([]byte("different policy"))
			case "event after barrier":
				barrier.DrainedAt = f.query.FinishedAt.Add(-time.Nanosecond)
			case "stale barrier":
				barrier.DrainedAt = f.query.FinishedAt.Add(-time.Minute)
			}
			prefix, err := f.coverage.VerifyPrefix(t.Context(), f.boundary, barrier)
			if err == nil || prefix != (CNPGNativeAuditVerifiedPrefix{}) {
				t.Fatalf("incomplete audit was certified: %v", err)
			}
			if name == "sink error" {
				if _, err := f.coverage.VerifyPrefix(t.Context(), f.boundary, f.barrier(2)); err != dborderowner.ErrUnavailable {
					t.Fatalf("sink fault was forgotten: %v", err)
				}
			}
		})
	}
}

func TestCNPGNativeAuditCoverageRefusesLostStart(t *testing.T) {
	t.Run("event before arming", func(t *testing.T) {
		f := newCNPGNativeAuditCoverageFixture(t)
		opening, _ := f.events()
		f.deliver(t, opening, http.StatusServiceUnavailable)
		if err := f.coverage.Arm(f.boundary, f.start); err != dborderowner.ErrUnavailable {
			t.Fatalf("armed after losing an event: %v", err)
		}
	})
	t.Run("already active file", func(t *testing.T) {
		f := newCNPGNativeAuditCoverageFixture(t)
		opening, _ := f.events()
		f.write(t, opening)
		if err := f.coverage.Arm(f.boundary, f.start); err != dborderowner.ErrUnavailable {
			t.Fatalf("armed after file started: %v", err)
		}
		f.writeRaw(t, nil)
		if err := f.coverage.Arm(f.boundary, f.start); err != dborderowner.ErrUnavailable {
			t.Fatalf("armed after file was truncated: %v", err)
		}
	})
	t.Run("truncated native webhook event", func(t *testing.T) {
		f := newCNPGNativeAuditCoverageFixture(t)
		f.arm(t)
		opening, completed := f.events()
		f.deliver(t, opening, http.StatusOK)
		altered := maps.Clone(completed)
		altered["annotations"] = map[string]string{"audit.k8s.io/truncated": "true"}
		f.deliver(t, altered, http.StatusServiceUnavailable)
		f.deliver(t, completed, http.StatusServiceUnavailable)
		f.write(t, opening, completed)
		if _, err := f.coverage.VerifyPrefix(t.Context(), f.boundary, f.barrier(2)); err != dborderowner.ErrUnavailable {
			t.Fatalf("webhook epoch continued after truncation: %v", err)
		}
	})
}

type cnpgNativeAuditCoverageFixture struct {
	coverage          *CNPGNativeAuditCoverage
	path              string
	webhook, boundary *tls.ConnectionState
	start             CNPGNativeAuditCheckpoint
	query             CNPGQualificationAuditQuery
}

func newCNPGNativeAuditCoverageFixture(t *testing.T) cnpgNativeAuditCoverageFixture {
	t.Helper()
	query := cnpgNativeAuditTestQualificationQuery()
	query.RequestURI = strings.Replace(query.RequestURI, "/"+query.Target.Namespace+"/", "/"+cnpgInfrastructureNamespace+"/", 1)
	query.Target.Namespace = cnpgInfrastructureNamespace
	const webhookURI = "spiffe://fixture.local/apiserver-audit"
	const boundaryURI = "spiffe://fixture.local/installation-owner"
	webhook, boundary := fixturePeer(t, webhookURI), fixturePeer(t, boundaryURI)
	path := filepath.Join(testfs.PrivateDir(t), "audit.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	epoch := CNPGNativeAuditCoverageEpoch{
		APIServer:           CNPGWriterGuardAPIServer{Origin: "https://kind.test", UID: uid(1070), SPKISHA256: sha256.Sum256([]byte("serving key"))},
		Namespace:           cnpgInstallationNamespace(query.Target.NamespaceTarget),
		ConfigurationSHA256: sha256.Sum256([]byte("audit profile")),
	}
	coverage, err := NewCNPGNativeAuditCoverage(CNPGNativeAuditCoverageConfig{Epoch: epoch, Path: path,
		Webhook:  CNPGNativeAuditCoveragePeer{URI: webhookURI, SPKISHA256: sha256.Sum256(webhook.PeerCertificates[0].RawSubjectPublicKeyInfo)},
		Boundary: CNPGNativeAuditCoveragePeer{URI: boundaryURI, SPKISHA256: sha256.Sum256(boundary.PeerCertificates[0].RawSubjectPublicKeyInfo)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := coverage.Close(); err != nil {
			t.Error(err)
		}
	})
	return cnpgNativeAuditCoverageFixture{coverage: coverage, path: path, webhook: webhook, boundary: boundary, query: query,
		start: CNPGNativeAuditCheckpoint{Epoch: epoch, DrainedAt: query.StartedAt.Add(-2 * cnpgAuditClockSkew), Metrics: &CNPGNativeAuditMetrics{}},
	}
}

func (f cnpgNativeAuditCoverageFixture) arm(t *testing.T) {
	t.Helper()
	if err := f.coverage.Arm(f.boundary, f.start); err != nil {
		t.Fatal(err)
	}
}

func (f cnpgNativeAuditCoverageFixture) events() (map[string]any, map[string]any) {
	completed := cnpgNativeAuditTestQualificationEvent(f.query)
	return cnpgNativeAuditTestOpening(completed), completed
}

func (f cnpgNativeAuditCoverageFixture) competitorEvents() (map[string]any, map[string]any) {
	_, completed := f.events()
	completed["auditID"] = uid(1074)
	completed["responseStatus"] = map[string]int{"code": 403}
	delete(completed, "responseObject")
	delete(completed, "requestObject")
	return cnpgNativeAuditTestOpening(completed), completed
}

func (f cnpgNativeAuditCoverageFixture) barrier(events uint64) CNPGNativeAuditBarrier {
	return CNPGNativeAuditBarrier{Challenge: uid(1075), CNPGNativeAuditCheckpoint: CNPGNativeAuditCheckpoint{
		Epoch: f.start.Epoch, DrainedAt: time.Now().UTC(), Metrics: &CNPGNativeAuditMetrics{Events: events},
	}}
}

func (f cnpgNativeAuditCoverageFixture) deliver(t *testing.T, event map[string]any, status int) {
	t.Helper()
	item := maps.Clone(event)
	delete(item, "apiVersion")
	delete(item, "kind")
	packet := map[string]any{"apiVersion": "audit.k8s.io/v1", "kind": "EventList", "metadata": map[string]any{}, "items": []any{item}}
	request := httptest.NewRequest(http.MethodPost, CNPGNativeAuditWebhookPath, bytes.NewReader(encodeCNPGNativeAuditTestEvent(t, packet)))
	request.TLS = f.webhook
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	f.coverage.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("webhook returned %d, wanted %d", response.Code, status)
	}
}

func (f cnpgNativeAuditCoverageFixture) write(t *testing.T, events ...map[string]any) []byte {
	t.Helper()
	var lines [][]byte
	for _, event := range events {
		lines = append(lines, encodeCNPGNativeAuditTestEvent(t, event))
	}
	raw := cnpgNativeAuditTestPrefix(lines...)
	f.writeRaw(t, raw)
	return raw
}

func (f cnpgNativeAuditCoverageFixture) writeRaw(t *testing.T, raw []byte) {
	t.Helper()
	if err := os.WriteFile(f.path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
