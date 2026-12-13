// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testFenceAuditID   = "34f954a8-e5e0-4aa0-989a-4368d3e90636"
	testFenceCandidate = "ea5fcff3-abbe-4e93-af16-8e1d7de20d29"
	testFenceRunUID    = "f63bfa07-31c7-4695-894a-de4550cb7707"
	testFenceWriter    = "system:serviceaccount:iori:job-writer"
	testFenceWriterUID = "56b07acc-a0dd-4e7f-ab8f-2fc0ec785a75"
	testFenceWebhook   = "account-a.jobs.iori.example"
)

type fenceAuditSourceFunc func(context.Context, string, string, string) ([]byte, error)

func (f fenceAuditSourceFunc) ReadJobFenceCreateAudit(ctx context.Context, auditID, writer, writerUID string) ([]byte, error) {
	return f(ctx, auditID, writer, writerUID)
}

func fenceAuditQuery(retained JobObject) JobFenceCreateAuditQuery {
	return JobFenceCreateAuditQuery{AuditID: testFenceAuditID, Writer: testFenceWriter, WriterUID: testFenceWriterUID,
		WebhookName: testFenceWebhook, Retained: retained}
}

func fenceAuditEvent(t *testing.T, code int) map[string]any {
	t.Helper()
	claim := arbiterClaim()
	annotation := map[string]any{
		"namespace": "account-a", "namespaceUID": "namespace-a", "name": claim.Name, "fenceMarker": claim.FenceMarker,
		"candidateUID": testFenceCandidate, "sentinelImage": arbiterImage, "matchLabels": map[string]string{"scope": "migration"},
	}
	key := JobFenceCreateAuditAnnotation
	status := map[string]any{"metadata": map[string]any{}, "code": code}
	switch code {
	case http.StatusConflict:
		status["status"], status["reason"], status["message"] = "Failure", "AlreadyExists", `jobs.batch "migrate-54" already exists`
		status["details"] = map[string]any{"name": claim.Name, "group": "batch", "kind": "jobs"}
	case http.StatusForbidden:
		status["status"], status["reason"] = "Failure", "Forbidden"
		status["message"] = `admission webhook "account-a.jobs.iori.example" denied the request: ` + JobFenceCreateRetainedRunDenialMessage
		key = JobFenceCreateDenialAuditAnnotation
		annotation["retainedRunUID"] = testFenceRunUID
	}
	return map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete", "verb": "create",
		"auditID": testFenceAuditID, "requestURI": arbiterCollection, "requestReceivedTimestamp": "2026-12-13T10:00:00.123000Z",
		"stageTimestamp": "2026-12-13T10:00:00.345000Z", "user": map[string]any{"username": testFenceWriter, "uid": testFenceWriterUID},
		"objectRef":      map[string]any{"resource": "jobs", "namespace": "account-a", "name": claim.Name, "apiGroup": "batch", "apiVersion": "v1"},
		"responseStatus": status,
		"annotations":    map[string]any{testFenceWebhook + "/" + key: string(fenceAuditJSON(t, annotation))},
	}
}

func fenceAuditJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestConfirmFenceCreateAuditReadsRetainedNativeJob(t *testing.T) {
	run := JobObject{UID: testFenceRunUID, Kind: JobKindRun}
	sentinel := JobObject{UID: testFenceCandidate, Kind: JobKindFence}
	for _, tc := range []struct {
		name                 string
		code                 int
		wantRetained, actual JobObject
		wantResult           JobFenceCreateAuditResult
		wantErr              error
	}{
		{name: "run wins", code: 409, wantRetained: run, actual: run, wantResult: JobFenceCreateCollision},
		{name: "sentinel wins", code: 201, wantRetained: sentinel, actual: sentinel, wantResult: JobFenceCreateStored},
		{name: "already-retained run denied the fence", code: 403, wantRetained: run, actual: run, wantResult: JobFenceCreateDeniedRetainedRun},
		{name: "Job UID changed after denial", code: 403, wantRetained: run, actual: JobObject{UID: "other-uid", Kind: JobKindRun}, wantErr: ErrJobIdentityMismatch},
		{name: "same name changed UID", code: 409, wantRetained: run, actual: JobObject{UID: "other-uid", Kind: JobKindRun}, wantErr: ErrJobIdentityMismatch},
		{name: "job is absent", code: 409, wantRetained: run, wantErr: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim := arbiterClaim()
			var gets atomic.Int32
			job := fenceAuditTestStoredJob(t, claim, tc.actual)
			arbiter := newTestJobArbiter(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Errorf("expected a Most Recent GET, got %s %s", r.Method, r.URL)
				}
				gets.Add(1)
				switch r.URL.Path {
				case jobNamespacePath:
					writeJSON(w, arbiterNamespace)
				case jobPath:
					if tc.actual == (JobObject{}) {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusNotFound)
						_, _ = w.Write([]byte(arbiterJobMissing))
						return
					}
					writeJSON(w, job)
				default:
					t.Errorf("unexpected evidence path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}, func(cfg *JobArbiterConfig) {
				cfg.MatchLabels = map[string]string{"scope": "migration"}
			})
			event := fenceAuditJSON(t, fenceAuditEvent(t, tc.code))
			source := fenceAuditSourceFunc(func(_ context.Context, id, writer, uid string) ([]byte, error) {
				if id != testFenceAuditID || writer != testFenceWriter || uid != testFenceWriterUID {
					t.Fatalf("queried the wrong audit subject: %s %s %s", id, writer, uid)
				}
				return event, nil
			})
			got, err := arbiter.ConfirmFenceCreateAudit(t.Context(), claim, fenceAuditQuery(tc.wantRetained), source)
			if !errors.Is(err, tc.wantErr) || gets.Load() != 3 {
				t.Fatalf("confirmation = %+v, %v (%d native reads)", got, err, gets.Load())
			}
			if tc.wantErr != nil {
				if got != (JobFenceCreateAuditEvidence{}) {
					t.Fatalf("rejected evidence exposed a fact: %+v", got)
				}
				return
			}
			wantTime := time.Date(2026, 12, 13, 10, 0, 0, 345000000, time.UTC)
			if got.Result != tc.wantResult || got.Retained != tc.wantRetained || got.AuditID != testFenceAuditID ||
				got.CandidateUID != testFenceCandidate || !got.CompletedAt.Equal(wantTime) {
				t.Fatalf("unexpected audit evidence: %+v", got)
			}
		})
	}
}

func TestFenceCreateDenialAuditRejectsUncertainOrForeignProof(t *testing.T) {
	a := &JobArbiter{path: arbiterCollection, sentinelImage: arbiterImage,
		scope: namespacedReader{namespace: "account-a", namespaceUID: "namespace-a", matchLabels: map[string]string{"scope": "migration"}}}
	claim, query := arbiterClaim(), fenceAuditQuery(JobObject{UID: testFenceRunUID, Kind: JobKindRun})
	key := testFenceWebhook + "/" + JobFenceCreateDenialAuditAnnotation
	for _, tc := range []struct {
		name        string
		changeEvent func(map[string]any)
		changeProof func(map[string]any)
	}{
		{name: "missing retained UID", changeProof: func(p map[string]any) { delete(p, "retainedRunUID") }},
		{name: "wrong retained UID", changeProof: func(p map[string]any) { p["retainedRunUID"] = "different-uid" }},
		{name: "retained UID reused as candidate", changeProof: func(p map[string]any) { p["candidateUID"] = testFenceRunUID }},
		{name: "exact denial text without its annotation", changeEvent: func(e map[string]any) {
			delete(e["annotations"].(map[string]any), key)
		}},
		{name: "another webhook claims the same denial", changeEvent: func(e map[string]any) {
			annotations := e["annotations"].(map[string]any)
			annotations["other.example/"+JobFenceCreateDenialAuditAnnotation] = annotations[key]
			delete(annotations, key)
		}},
		{name: "sibling webhook wraps the genuine denial text", changeEvent: func(e map[string]any) {
			s := e["responseStatus"].(map[string]any)
			s["message"] = `admission webhook "other.example" denied the request: ` + s["message"].(string)
		}},
		{name: "contradictory allow annotation", changeEvent: func(e map[string]any) {
			e["annotations"].(map[string]any)[testFenceWebhook+"/"+JobFenceCreateAuditAnnotation] = ""
		}},
		{name: "same response from a previous dispatch", changeEvent: func(e map[string]any) {
			e["auditID"] = testFenceCandidate
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := fenceAuditEvent(t, http.StatusForbidden)
			if tc.changeEvent != nil {
				tc.changeEvent(event)
			}
			if tc.changeProof != nil {
				annotations := event["annotations"].(map[string]any)
				var proof map[string]any
				if err := json.Unmarshal([]byte(annotations[key].(string)), &proof); err != nil {
					t.Fatal(err)
				}
				tc.changeProof(proof)
				annotations[key] = string(fenceAuditJSON(t, proof))
			}
			got, err := a.readFenceCreateAudit(fenceAuditJSON(t, event), claim, query)
			if !errors.Is(err, ErrInvalidJobFenceCreateAudit) || got != (JobFenceCreateAuditEvidence{}) {
				t.Fatalf("accepted uncertain denial evidence: %+v, %v", got, err)
			}
		})
	}
}

func fenceAuditTestStoredJob(t *testing.T, claim JobClaim, object JobObject) string {
	t.Helper()
	template, marker, parallelism := json.RawMessage(trustedJobPod), claim.RunMarker, 1
	if object.Kind == JobKindFence {
		a := &JobArbiter{sentinelImage: arbiterImage}
		template, marker, parallelism = a.fenceTemplate(), claim.FenceMarker, 0
	}
	return string(fenceAuditJSON(t, map[string]any{
		"kind": "Job", "apiVersion": "batch/v1",
		"metadata": map[string]any{"name": claim.Name, "namespace": "account-a", "uid": object.UID,
			"resourceVersion": "42", "labels": map[string]string{"scope": "migration"}, "finalizers": []string{JobRetentionFinalizer},
			"annotations": map[string]string{JobCommandAnnotation: marker, JobKindAnnotation: object.Kind, JobNamespaceUIDAnnotation: "namespace-a"}},
		"spec": map[string]any{"suspend": parallelism == 0, "parallelism": parallelism, "completions": 1, "backoffLimit": 0,
			"completionMode": "NonIndexed", "podReplacementPolicy": "Failed", "template": template},
	}))
}

func TestFenceCreateAuditRejectsUnscopedOrUncertainEvidence(t *testing.T) {
	a := &JobArbiter{path: arbiterCollection, sentinelImage: arbiterImage,
		scope: namespacedReader{namespace: "account-a", namespaceUID: "namespace-a", matchLabels: map[string]string{"scope": "migration"}}}
	claim, query := arbiterClaim(), fenceAuditQuery(JobObject{UID: testFenceRunUID, Kind: JobKindRun})
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"no protected annotation", func(e map[string]any) { delete(e, "annotations") }},
		{"wrong annotation issuer", func(e map[string]any) {
			e["annotations"] = map[string]any{"other.example/" + JobFenceCreateAuditAnnotation: "any"}
		}},
		{"wrong protected command", fenceAuditChangeAnnotation(claim.FenceMarker, claim.RunMarker)},
		{"wrong namespace lifetime", fenceAuditChangeAnnotation("namespace-a", "namespace-b")},
		{"wrong sentinel image", fenceAuditChangeAnnotation(arbiterImage, "registry.example/other/fence")},
		{"wrong match labels", fenceAuditChangeAnnotation("migration", "backup")},
		{"candidate is retained run", fenceAuditChangeAnnotation(testFenceCandidate, testFenceRunUID)},
		{"wrong audit ID", func(e map[string]any) { e["auditID"] = testFenceCandidate }},
		{"wrong username", func(e map[string]any) { e["user"].(map[string]any)["username"] = "system:anonymous" }},
		{"wrong user UID", func(e map[string]any) { e["user"].(map[string]any)["uid"] = testFenceCandidate }},
		{"impersonation", func(e map[string]any) { e["impersonatedUser"] = e["user"] }},
		{"dry run", func(e map[string]any) { e["requestURI"] = arbiterCollection + "?dryRun=All" }},
		{"body-bearing audit", func(e map[string]any) { e["requestObject"] = map[string]any{} }},
		{"initial stage", func(e map[string]any) { e["stage"] = "RequestReceived" }},
		{"wrong resource", func(e map[string]any) { e["objectRef"].(map[string]any)["resource"] = "cronjobs" }},
		{"wrong name", func(e map[string]any) { e["objectRef"].(map[string]any)["name"] = "migrate-55" }},
		{"wrong namespace", func(e map[string]any) { e["objectRef"].(map[string]any)["namespace"] = "account-b" }},
		{"wrong status resource", func(e map[string]any) {
			e["responseStatus"].(map[string]any)["details"].(map[string]any)["kind"] = "cronjobs"
		}},
		{"generic conflict", func(e map[string]any) { e["responseStatus"].(map[string]any)["reason"] = "Conflict" }},
		{"admission denial with collision code", func(e map[string]any) {
			s := e["responseStatus"].(map[string]any)
			s["message"] = `admission webhook "other.example" denied the request: ` + s["message"].(string)
		}},
		{"timeout", func(e map[string]any) { e["responseStatus"] = map[string]any{"code": 504} }},
		{"forbidden", func(e map[string]any) { e["responseStatus"] = map[string]any{"code": 403} }},
		{"created but slot retained a run", func(e map[string]any) { e["responseStatus"] = map[string]any{"code": 201} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := fenceAuditEvent(t, http.StatusConflict)
			tc.change(event)
			got, err := a.readFenceCreateAudit(fenceAuditJSON(t, event), claim, query)
			if !errors.Is(err, ErrInvalidJobFenceCreateAudit) || got != (JobFenceCreateAuditEvidence{}) {
				t.Fatalf("accepted uncertain evidence: %+v, %v", got, err)
			}
		})
	}
}

func fenceAuditChangeAnnotation(old, replacement string) func(map[string]any) {
	return func(e map[string]any) {
		a := e["annotations"].(map[string]any)
		key := testFenceWebhook + "/" + JobFenceCreateAuditAnnotation
		a[key] = strings.Replace(a[key].(string), old, replacement, 1)
	}
}
