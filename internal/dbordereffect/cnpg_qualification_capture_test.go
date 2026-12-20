// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const cnpgQualificationTestBearer = "fixture-qualifier-token"

func TestCNPGQualificationCollectorCorrelatesExactNativeDryRun(t *testing.T) {
	f := newCNPGQualificationCollectorFixture(t)
	signed, err := f.capture(t.Context())
	if err != nil || f.requests.Load() != 1 || f.auditReads != 1 || f.stateReads != 2 || f.credentialReads != 1 {
		t.Fatalf("capture returned %v after %d HTTP, %d audit, %d state and %d credential reads", err, f.requests.Load(),
			f.auditReads, f.stateReads, f.credentialReads)
	}
	capture := signed.Capture
	if capture.Request != f.request || capture.AuditID != f.auditID || !bytes.Equal(capture.Response, f.native) ||
		!f.plan.qualifier.verifier.validCapture(f.plan.draft.Objects[0], f.request, signed, time.Now()) {
		t.Fatal("independent verifier did not accept the exact native capture")
	}
}

func TestCNPGQualificationCollectorRebuildsInstalledDraft(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		f := newCNPGQualificationCollectorFixture(t)
		collector, err := NewCNPGQualificationCollector(f.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if corrupt {
			f.request.RequestDigest = f.request.DraftDigest
		}
		signed, err := collector.CaptureInstalled(t.Context(), f.request)
		if corrupt {
			if !errors.Is(err, dborderowner.ErrDenied) || f.requests.Load() != 0 || f.auditReads != 0 || f.credentialReads != 0 {
				t.Fatal("foreign draft digest reached the native dry-run", err)
			}
		} else if err != nil || f.requests.Load() != 1 || f.auditReads != 1 || signed.Capture.Request != f.request ||
			!f.plan.qualifier.verifier.validCapture(f.plan.draft.Objects[0], f.request, signed, time.Now()) {
			t.Fatal("the independently rendered body failed qualification", err)
		}
	}
}

func TestCNPGQualificationCollectorRejectsBeforePost(t *testing.T) {
	for _, tc := range []struct {
		name  string
		amend func(*cnpgQualificationCollectorFixture)
	}{
		{"wrong actor", func(f *cnpgQualificationCollectorFixture) { f.request.Actor.UID = uid(701) }},
		{"wrong namespace", func(f *cnpgQualificationCollectorFixture) { f.request.Target.NamespaceUID = uid(702) }},
		{"wrong draft", func(f *cnpgQualificationCollectorFixture) { f.request.DraftDigest = f.request.RequestDigest }},
		{"wrong state", func(f *cnpgQualificationCollectorFixture) { f.request.StateDigest = f.request.DraftDigest }},
		{"wrong request digest", func(f *cnpgQualificationCollectorFixture) { f.request.RequestDigest = f.request.DraftDigest }},
		{"different body encoding", func(f *cnpgQualificationCollectorFixture) { f.body = append(bytes.Clone(f.body), '\n') }},
		{"stale owner revision", func(f *cnpgQualificationCollectorFixture) { f.plan.state.Current.SpecRevision++ }},
		{"wrong current profile", func(f *cnpgQualificationCollectorFixture) { f.plan.state.ProfileDigest = f.request.StateDigest }},
		{"unavailable credential", func(f *cnpgQualificationCollectorFixture) {
			f.cfg.Credentials = func(context.Context, NamespaceTarget, WriterIdentity) (string, error) {
				return "", errors.New("confidential credential detail")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGQualificationCollectorFixture(t)
			tc.amend(f)
			if signed, err := f.capture(t.Context()); err == nil || len(signed.Signature) != 0 || f.requests.Load() != 0 || f.auditReads != 0 {
				t.Fatalf("invalid input or live state reached the native boundary: %v", err)
			}
		})
	}
}

func TestCNPGQualificationCollectorRejectsNativeResponseWithoutAudit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		amend func(http.ResponseWriter, *http.Request, *cnpgQualificationCollectorFixture) bool
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request, _ *cnpgQualificationCollectorFixture) bool {
			http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
			return true
		}},
		{"missing Audit-ID", func(w http.ResponseWriter, _ *http.Request, _ *cnpgQualificationCollectorFixture) bool {
			w.Header().Del("Audit-ID")
			return false
		}},
		{"duplicate Audit-ID", func(w http.ResponseWriter, _ *http.Request, f *cnpgQualificationCollectorFixture) bool {
			w.Header().Add("Audit-ID", f.auditID)
			return false
		}},
		{"nonce as Audit-ID", func(w http.ResponseWriter, _ *http.Request, f *cnpgQualificationCollectorFixture) bool {
			w.Header().Set("Audit-ID", f.request.Nonce)
			return false
		}},
		{"unexpected encoding", func(w http.ResponseWriter, _ *http.Request, _ *cnpgQualificationCollectorFixture) bool {
			w.Header().Set("Content-Encoding", "gzip")
			return false
		}},
		{"oversized response", func(w http.ResponseWriter, _ *http.Request, _ *cnpgQualificationCollectorFixture) bool {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxReviewSize+1))
			return true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGQualificationCollectorFixture(t)
			f.amendHTTP = tc.amend
			if signed, err := f.capture(t.Context()); err != dborderowner.ErrUnavailable || len(signed.Signature) != 0 ||
				f.requests.Load() != 1 || f.auditReads != 0 {
				t.Fatalf("unexpected native response authorized more processing: %v", err)
			}
		})
	}
	t.Run("wrong TLS authority", func(t *testing.T) {
		f := newCNPGQualificationCollectorFixture(t)
		unrelated := fixturePeer(t, "spiffe://fixture.local/ns/control-plane/sa/unrelated")
		f.cfg.CAFile = cnpgCreateClientTestCA(t, unrelated.PeerCertificates[0])
		if signed, err := f.capture(t.Context()); err != dborderowner.ErrUnavailable || len(signed.Signature) != 0 ||
			f.requests.Load() != 0 || f.auditReads != 0 {
			t.Fatalf("wrong TLS authority received the credential or produced a capture: %v", err)
		}
	})
}

func TestCNPGQualificationCollectorRejectsMissingOrConflictingAudit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		amend func(*cnpgQualificationCollectorFixture, *CNPGQualificationAuditBatch, map[string]any)
	}{
		{"missing", func(_ *cnpgQualificationCollectorFixture, batch *CNPGQualificationAuditBatch, _ map[string]any) {
			batch.Events = nil
		}},
		{"duplicate", func(_ *cnpgQualificationCollectorFixture, batch *CNPGQualificationAuditBatch, _ map[string]any) {
			batch.Events = make([][]byte, 2)
		}},
		{"wrong audit source", func(_ *cnpgQualificationCollectorFixture, batch *CNPGQualificationAuditBatch, _ map[string]any) {
			batch.Namespace.ClusterID = "unexpected"
		}},
		{"wrong Audit-ID", func(_ *cnpgQualificationCollectorFixture, _ *CNPGQualificationAuditBatch, event map[string]any) {
			event["auditID"] = uid(705)
		}},
		{"wrong actor", func(_ *cnpgQualificationCollectorFixture, _ *CNPGQualificationAuditBatch, event map[string]any) {
			event["user"].(map[string]string)["uid"] = uid(706)
		}},
		{"missing guard marker", func(_ *cnpgQualificationCollectorFixture, _ *CNPGQualificationAuditBatch, event map[string]any) {
			delete(event, "annotations")
		}},
		{"stale audit", func(_ *cnpgQualificationCollectorFixture, _ *CNPGQualificationAuditBatch, event map[string]any) {
			event["requestReceivedTimestamp"] = time.Now().UTC().Add(-time.Minute)
		}},
		{"substituted metadata", func(_ *cnpgQualificationCollectorFixture, _ *CNPGQualificationAuditBatch, event map[string]any) {
			response := jsonObject(event["responseObject"].(json.RawMessage))
			response["metadata"].(map[string]any)["resourceVersion"] = "12345"
			event["responseObject"] = response
		}},
		{"namespace changed before signing", func(f *cnpgQualificationCollectorFixture, _ *CNPGQualificationAuditBatch, _ map[string]any) {
			f.plan.state.Namespace.NamespaceUID = uid(709)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGQualificationCollectorFixture(t)
			f.amendAudit = tc.amend
			if signed, err := f.capture(t.Context()); err == nil || len(signed.Signature) != 0 || f.requests.Load() != 1 || f.auditReads != 1 {
				t.Fatalf("uncertain or stale native evidence produced an attestation: %v", err)
			}
		})
	}
}

type cnpgQualificationCollectorFixture struct {
	t               *testing.T
	plan            *cnpgQualifierFixture
	request         CNPGQualificationRequest
	body, native    json.RawMessage
	auditID         string
	cfg             CNPGQualificationCollectorConfig
	requests        atomic.Int32
	auditReads      int
	stateReads      int
	credentialReads int
	amendHTTP       func(http.ResponseWriter, *http.Request, *cnpgQualificationCollectorFixture) bool
	amendAudit      func(*cnpgQualificationCollectorFixture, *CNPGQualificationAuditBatch, map[string]any)
}

func newCNPGQualificationCollectorFixture(t *testing.T) *cnpgQualificationCollectorFixture {
	t.Helper()
	plan := newCNPGQualifierFixture(t)
	f := &cnpgQualificationCollectorFixture{t: t, plan: plan, auditID: uid(710),
		request: plan.qualifier.verifier.dryRunRequest(plan.draft, plan.state, 0, uid(711)),
		body:    plan.draft.Objects[0].Object, native: plan.native.Objects[0]}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(server.Close)
	f.cfg = CNPGQualificationCollectorConfig{Origin: server.URL, CAFile: cnpgCreateClientTestCA(t, server.Certificate()), Timeout: 3 * time.Second,
		Renderer: plan.renderer, Actor: f.request.Actor, SigningKey: plan.collectorKey,
		ReadState: func(_ context.Context, order dborderowner.EffectOrder) (CNPGQualificationState, error) {
			f.stateReads++
			if order != plan.draft.Order {
				t.Fatal("collector requested a different order at its state boundary")
			}
			return plan.state, nil
		}, Credentials: func(_ context.Context, namespace NamespaceTarget, actor WriterIdentity) (string, error) {
			f.credentialReads++
			if f.stateReads == 0 || namespace != plan.state.Namespace || actor != f.request.Actor {
				t.Fatal("collector requested a credential outside the current enrolled state")
			}
			return cnpgQualificationTestBearer, nil
		}, ReadAudit: f.readAudit}
	return f
}

func (f *cnpgQualificationCollectorFixture) capture(ctx context.Context) (SignedCNPGQualificationCapture, error) {
	f.t.Helper()
	collector, err := NewCNPGQualificationCollector(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return collector.Capture(ctx, f.request, f.body)
}

func (f *cnpgQualificationCollectorFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	raw, err := io.ReadAll(r.Body)
	if err != nil || !bytes.Equal(raw, f.body) || r.Method != http.MethodPost || r.ProtoMajor != 1 || !r.Close ||
		r.RequestURI != f.request.RequestURI() || r.Header.Get("Authorization") != "Bearer "+cnpgQualificationTestBearer ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Audit-ID") != "" ||
		r.Header.Get("Impersonate-User") != "" || r.Header.Get("Idempotency-Key") != "" {
		f.t.Error("collector sent a different native request")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Audit-ID", f.auditID)
	if f.amendHTTP != nil && f.amendHTTP(w, r, f) {
		return
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(f.native)
}

func (f *cnpgQualificationCollectorFixture) readAudit(_ context.Context, query CNPGQualificationAuditQuery) (CNPGQualificationAuditBatch, error) {
	f.auditReads++
	if f.requests.Load() != 1 || query.Target != f.request.Target || query.RequestURI != f.request.RequestURI() || query.AuditID != f.auditID ||
		query.StartedAt.IsZero() || query.FinishedAt.Before(query.StartedAt) {
		f.t.Fatal("audit query was detached from the native exchange")
	}
	requestObject := jsonObject(f.body)
	requestObject["spec"].(map[string]any)["enablePDB"] = true
	event := map[string]any{"apiVersion": "audit.k8s.io/v1", "kind": "Event", "auditID": f.auditID,
		"level": "RequestResponse", "stage": "ResponseComplete", "verb": "create", "requestURI": f.request.RequestURI(),
		"requestReceivedTimestamp": query.StartedAt, "stageTimestamp": query.FinishedAt,
		"user": map[string]string{"username": f.request.Actor.Username, "uid": f.request.Actor.UID},
		"objectRef": map[string]string{"name": f.request.Target.Name, "namespace": f.request.Target.Namespace,
			"resource": f.request.Target.Resource, "apiGroup": cnpgGroup, "apiVersion": cnpgVersion},
		"annotations":   map[string]string{cnpgQualificationGuardMarker(f.request.Target.NamespaceUID, f.request.Actor.UID): f.request.Actor.UID},
		"requestObject": requestObject, "responseObject": f.native, "responseStatus": map[string]int{"code": http.StatusCreated}}
	batch := CNPGQualificationAuditBatch{Namespace: f.plan.state.Namespace, Events: make([][]byte, 1)}
	if f.amendAudit != nil {
		f.amendAudit(f, &batch, event)
	}
	if len(batch.Events) == 1 {
		raw, err := json.Marshal(event)
		if err != nil {
			f.t.Fatal(err)
		}
		batch.Events[0] = raw
	}
	return batch, nil
}
