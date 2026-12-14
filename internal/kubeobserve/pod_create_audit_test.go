// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/podshape"
)

const (
	admittedTestUID     = "7b993709-0bcf-49fb-9a87-e6e292ee6080"
	admittedTestAuditID = "34f954a8-e5e0-4aa0-989a-4368d3e90636"
	admittedTestURI     = "/api/v1/namespaces/account-a/pods?fieldManager=replicaset-controller"
)

func admittedPodFixture(t *testing.T) (PodCreateAuditQuery, []provenanceResponse, string) {
	t.Helper()
	query := PodCreateAuditQuery{
		PodProvenanceQuery: provenanceQuery(),
		WebhookName:        "validate.launcher.iori.example",
		Creator:            "system:serviceaccount:kube-system:replicaset-controller",
	}
	query.UID = admittedTestUID
	responses := provenanceFixture()
	replaced := strings.Replace(provenancePod, "pod-a", admittedTestUID, 1)
	responses[2].body = strings.Replace(replaced, `"spec":{`, `"spec":{"nodeName":"node-a",`, 1)
	digest, err := podshape.Persisted([]byte(responses[2].body))
	if err != nil {
		t.Fatal(err)
	}
	event := fmt.Sprintf(`{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","stage":"ResponseComplete",
		"verb":"create","auditID":%q,"requestURI":%q,
		"requestReceivedTimestamp":"2026-12-05T12:00:00.000001Z",
		"stageTimestamp":"2026-12-05T12:00:00.000002Z",
		"user":{"username":%q,"groups":["system:serviceaccounts"]},
		"objectRef":{"resource":"pods","namespace":"account-a","apiVersion":"v1"},
		"responseStatus":{"code":201},
		"annotations":{"%s/%s":%q}
	}`, admittedTestAuditID, admittedTestURI, query.Creator, query.WebhookName, podshape.AuditAnnotationKey, digest)
	return query, responses, event
}

func TestGetAdmittedFromAuditChecksTrustedEventAndPersistedPod(t *testing.T) {
	query, responses, event := admittedPodFixture(t)
	reader, calls := provenanceReaderFixture(t, responses, nil)

	got, err := reader.GetAdmittedFromAudit(t.Context(), query, []byte(event))
	completed := time.Date(2026, 12, 5, 12, 0, 0, 2000, time.UTC)
	if err != nil || calls.Load() != 5 || got.AuditID != admittedTestAuditID || !got.CompletedAt.Equal(completed) ||
		got.Pod.UID != query.UID || got.Pod.NodeName != "node-a" || got.NamespaceUID != "namespace-a" ||
		got.ServiceAccountUID != "sa-a" || got.Controller != query.Owner || !strings.Contains(event, got.TemplateDigest) ||
		!podShapeDigest.MatchString(got.TemplateDigest) {
		t.Fatalf("admitted Pod = %#v, API requests = %d, error = %v", got, calls.Load(), err)
	}
}

func TestVerifyAdmittedLaunchChecksTheBytesBoundToCreate(t *testing.T) {
	query, responses, event := admittedPodFixture(t)
	reader, calls := provenanceReaderFixture(t, responses, nil)
	checked := false
	result, err := reader.VerifyAdmittedLaunch(t.Context(), query, []byte(event), func(raw json.RawMessage) error {
		if string(raw) != responses[2].body {
			t.Fatal("expected the exact persisted Pod")
		}
		checked = true
		return errors.New("approval did not match")
	})
	if !checked || !errors.Is(err, ErrPodShapeMismatch) || result.Pod.UID != "" || calls.Load() != 3 {
		t.Fatalf("invalid admitted result: verified=%v calls=%d result=%v err=%v", checked, calls.Load(), result.Pod.UID, err)
	}
}

func TestGetAdmittedFromAuditUsesPersistedUIDAfterGeneratedNameRetry(t *testing.T) {
	query, responses, event := admittedPodFixture(t)
	digest, err := podshape.Persisted([]byte(responses[2].body))
	if err != nil {
		t.Fatal(err)
	}
	unscoped := "sha256:" + strings.Repeat("f", 64)
	event = strings.Replace(event, digest, unscoped, 1)
	event = strings.Replace(event, `"annotations":{`, fmt.Sprintf(`"annotations":{%q:%q,`,
		query.WebhookName+"/"+podshape.AuditAnnotationKeyForPod(string(query.UID)), digest), 1)
	reader, calls := provenanceReaderFixture(t, responses, nil)
	got, err := reader.GetAdmittedFromAudit(t.Context(), query, []byte(event))
	if err != nil || got.TemplateDigest != digest || got.AuditID != admittedTestAuditID || calls.Load() != 5 {
		t.Fatalf("retried Pod = %#v, API requests = %d, error = %v", got, calls.Load(), err)
	}
}

func TestGetAdmittedFromAuditRejectsUntrustedEvidenceBeforeReading(t *testing.T) {
	query, _, event := admittedPodFixture(t)
	for _, test := range []struct{ name, old, replacement string }{
		{"wrong stage", "ResponseComplete", "RequestReceived"},
		{"wrong level", `"Metadata"`, `"RequestResponse"`},
		{"wrong verb", `"create"`, `"update"`},
		{"dry-run even when escaped", "fieldManager=", "%64ryRun=All&fieldManager="},
		{"malformed query", "fieldManager=", "bad=%XX&fieldManager="},
		{"absolute URI", "/api/v1/namespaces/", "https://example.test/api/v1/namespaces/"},
		{"foreign URI", "/account-a/pods", "/account-b/pods"},
		{"named URI", "/pods?", "/pods/worker-a?"},
		{"non-success", `"code":201`, `"code":403`},
		{"different creator", query.Creator, "system:serviceaccount:kube-system:other-controller"},
		{"impersonation", `"user":`, `"impersonatedUser":{"username":"other"},"user":`},
		{"request body present", `"user":`, `"requestObject":{},"user":`},
		{"response body present", `"user":`, `"responseObject":null,"user":`},
		{"foreign webhook", query.WebhookName, "other.launcher.iori.example"},
		{"malformed UID annotation blocks fallback", `"annotations":{`, fmt.Sprintf(`"annotations":{%q:"",`,
			query.WebhookName+"/"+podshape.AuditAnnotationKeyForPod(string(query.UID)))},
		{"duplicate annotation", `"annotations":{`, `"annotations":{"validate.launcher.iori.example/iori-structural-pod-shape-v1":"sha256:duplicate",`},
		{"foreign object", `"namespace":"account-a"`, `"namespace":"account-b"`},
		{"wrong named object", `"resource":"pods",`, `"resource":"pods","name":"other",`},
		{"wrong UID on object reference", `"resource":"pods",`, `"resource":"pods","uid":"other",`},
		{"subresource", `"resource":"pods",`, `"resource":"pods","subresource":"binding",`},
		{"wrong API group", `"resource":"pods",`, `"resource":"pods","apiGroup":"apps",`},
		{"wrong audit ID", admittedTestAuditID, "not-a-uuid"},
		{"timestamps reversed", "12:00:00.000002Z", "11:59:00.000002Z"},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, calls := provenanceReaderFixture(t, nil, nil)
			mutated := strings.Replace(event, test.old, test.replacement, 1)
			if mutated == event {
				t.Fatal("audit event mutation did not apply")
			}
			got, err := reader.GetAdmittedFromAudit(t.Context(), query, []byte(mutated))
			if !errors.Is(err, ErrInvalidPodCreateAudit) || calls.Load() != 0 || got.AuditID != "" {
				t.Fatalf("admitted Pod = %#v, API requests = %d, error = %v", got, calls.Load(), err)
			}
		})
	}
}

func TestGetAdmittedFromAuditRejectsReusedEvidenceForRecreatedOrChangedPod(t *testing.T) {
	for _, test := range []struct{ name, old, replacement string }{
		{"different admitted UID", admittedTestUID, "b4cfba02-2537-4ef4-ad39-ecea0568f5bf"},
		{"different admitted shape", `"nodeName":"node-a",`, `"nodeName":"node-a","hostNetwork":true,`},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, responses, event := admittedPodFixture(t)
			responses = responses[:3]
			responses[2].body = strings.Replace(responses[2].body, test.old, test.replacement, 1)
			if test.name == "different admitted UID" {
				query.UID = UID(test.replacement)
			}
			reader, calls := provenanceReaderFixture(t, responses, nil)
			got, err := reader.GetAdmittedFromAudit(t.Context(), query, []byte(event))
			if !errors.Is(err, ErrPodShapeMismatch) || calls.Load() != 3 || got.AuditID != "" {
				t.Fatalf("admitted Pod = %#v, API requests = %d, error = %v", got, calls.Load(), err)
			}
		})
	}
}
