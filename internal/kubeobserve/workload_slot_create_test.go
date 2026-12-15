// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	slotTestApplication = "iap-0123456789abcdefg"
	slotTestCollection  = "/apis/apps/v1/namespaces/account-a/deployments"
	slotTestAccountPath = workloadFenceNamespacePath + "/serviceaccounts/" + slotTestApplication
	slotTestAccount     = `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"` + slotTestApplication + `","namespace":"account-a","uid":"sa-a","resourceVersion":"29"}}`
	slotTestNotFound    = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"details":{"name":"worker","group":"apps","kind":"deployments"}}`
	slotTestConflict    = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"AlreadyExists","code":409,"details":{"name":"worker","group":"apps","kind":"deployments"}}`
	slotTestImage       = "registry.test/dormant@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	slotTestWriter      = "system:serviceaccount:iori:slot-creator"
	slotTestWebhook     = "workload-slot.admission.iori.example"
)

func TestWorkloadSlotCreatesDormantDeploymentOnce(t *testing.T) {
	f := newWorkloadSlotFixture(t, slotBehavior{})
	send, err := f.prepare(t)
	if err != nil || f.posts.Load() != 0 {
		t.Fatalf("Prepare made %d POST requests, got %v", f.posts.Load(), err)
	}
	state, err := send(t.Context())
	if err != nil || state.Object.UID != "deployment-a" || state.ResourceVersion != "41" ||
		state.Object.NamespaceUID != "namespace-a" || state.Gate != "bootstrap" || state.Command != "none" {
		t.Fatalf("send returned %#v, %v", state, err)
	}
	if _, err := send(t.Context()); !errors.Is(err, ErrWorkloadSlotUnconfirmed) || f.posts.Load() != 1 {
		t.Fatalf("replayed dispatch made %d POSTs, got %v", f.posts.Load(), err)
	}
	if _, err := f.prepare(t); !errors.Is(err, ErrWorkloadSlotOccupied) {
		t.Fatalf("Prepare on an occupied name returned %v", err)
	}
	f.mu.Lock()
	f.deployment = []byte(strings.Replace(string(f.deployment), "deployment-a", "foreign-uid", 1))
	f.mu.Unlock()
	if _, err := f.creator.ReadCreated(t.Context(), f.intent, "deployment-a"); !errors.Is(err, ErrWorkloadSlotUnconfirmed) {
		t.Fatalf("ReadCreated returned %v for a mismatched UID", err)
	}
}

func TestWorkloadSlotLostReplyNeedsExactAdmissionAuditAndUID(t *testing.T) {
	f := newWorkloadSlotFixture(t, slotBehavior{loseReply: true})
	send, err := f.prepare(t)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := send(t.Context()); !errors.Is(err, ErrWorkloadSlotUnconfirmed) || state.Object.UID != "" {
		t.Fatalf("lost reply disclosed UID %q, errored %v", state.Object.UID, err)
	}
	for _, tc := range []struct {
		name  string
		audit WorkloadSlotCreateAudit
	}{
		{name: "missing audit source"},
		{name: "collision", audit: f.audit(slotTestWriter, "deployment-a", http.StatusConflict)},
		{name: "different writer", audit: f.audit("system:serviceaccount:iori:other", "deployment-a", http.StatusCreated)},
		{name: "different candidate", audit: f.audit(slotTestWriter, "deployment-b", http.StatusCreated)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := f.creator.RecoverCreated(t.Context(), f.intent, tc.audit)
			if state.Object.UID != "" || !errors.Is(err, ErrWorkloadSlotUnconfirmed) {
				t.Fatalf("accepted incomplete evidence %#v, %v", state, err)
			}
		})
	}
	otherIntent, err := NewWorkloadSlotCreateIntent(f.intent.AssignmentDigest)
	if err != nil {
		t.Fatal(err)
	}
	audit := f.audit(slotTestWriter, "deployment-a", http.StatusCreated)
	if state, err := f.creator.RecoverCreated(t.Context(), otherIntent, audit); state.Object.UID != "" ||
		!errors.Is(err, ErrWorkloadSlotUnconfirmed) {
		t.Fatalf("accepted evidence from a different dispatch %#v, %v", state, err)
	}
	if state, err := f.creator.RecoverCreated(t.Context(), f.intent, audit); err != nil || state.Object.UID != "deployment-a" || f.posts.Load() != 1 {
		t.Fatalf("RecoverCreated = %#v, %v with %d POSTs", state, err, f.posts.Load())
	}
}

func TestWorkloadSlotConflictDoesNotAdoptLookalikeDeployment(t *testing.T) {
	f := newWorkloadSlotFixture(t, slotBehavior{conflict: true})
	send, err := f.prepare(t)
	if err != nil {
		t.Fatal(err)
	}
	state, err := send(t.Context())
	if !errors.Is(err, ErrWorkloadSlotUnconfirmed) || state.Object.UID != "" || f.pointReads.Load() != 1 || f.posts.Load() != 1 {
		t.Fatalf("conflict = %#v, %v with %d POSTs and %d Deployment GETs", state, err, f.posts.Load(), f.pointReads.Load())
	}
}

func TestWorkloadSlotRechecksBothIdentitiesBeforeAcceptingRecoveredUID(t *testing.T) {
	for _, identity := range []string{"namespace-a", "sa-a"} {
		t.Run(identity, func(t *testing.T) {
			f := newWorkloadSlotFixture(t, slotBehavior{loseReply: true, changeOnPointRead: identity})
			send, err := f.prepare(t)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := send(t.Context()); !errors.Is(err, ErrWorkloadSlotUnconfirmed) {
				t.Fatalf("send = %v", err)
			}
			audit := f.audit(slotTestWriter, "deployment-a", http.StatusCreated)
			if state, err := f.creator.RecoverCreated(t.Context(), f.intent, audit); err == nil || state.Object.UID != "" || f.pointReads.Load() != 2 {
				t.Fatalf("accepted an identity change during readback: %#v, %v with %d Deployment GETs", state, err, f.pointReads.Load())
			}
		})
	}
}

func TestWorkloadSlotRefusesDispatchAfterServiceAccountReplacement(t *testing.T) {
	f := newWorkloadSlotFixture(t, slotBehavior{})
	send, err := f.prepare(t)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.changed = "sa-a"
	f.mu.Unlock()
	if state, err := send(t.Context()); err == nil || state.Object.UID != "" || f.posts.Load() != 0 {
		t.Fatalf("sent CREATE after replacing ServiceAccount: %#v, %v with %d POSTs", state, err, f.posts.Load())
	}
}

type workloadSlotFixture struct {
	creator  *WorkloadSlotCreator
	intent   WorkloadSlotCreateIntent
	marker   string
	behavior slotBehavior

	mu         sync.Mutex
	posts      atomic.Int32
	pointReads atomic.Int32
	changed    string
	deployment []byte
}

type slotBehavior struct {
	loseReply         bool
	conflict          bool
	changeOnPointRead string
}

func (f *workloadSlotFixture) prepare(t *testing.T) (func(context.Context) (workloadfence.ObjectState, error), error) {
	t.Helper()
	return f.creator.Prepare(t.Context(), f.intent, func(context.Context) error { return nil })
}

func newWorkloadSlotFixture(t *testing.T, behavior slotBehavior) *workloadSlotFixture {
	t.Helper()
	f := &workloadSlotFixture{behavior: behavior}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }, nil)
	var err error
	f.creator, err = NewWorkloadSlotCreator(WorkloadSlotCreatorConfig{
		Config: config, ClusterID: "cluster-a", AccountID: "account-a", ApplicationID: slotTestApplication,
		DeploymentName: "worker", NamespaceUID: "namespace-a", ServiceAccountUID: "sa-a", DormantImage: slotTestImage,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.intent, err = NewWorkloadSlotCreateIntent("sha256:" + strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	f.marker, err = f.creator.intentMarker(f.intent)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *workloadSlotFixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == workloadFenceNamespacePath:
		writeJSON(w, f.replaceIdentity(workloadFenceNamespace))
	case r.Method == http.MethodGet && r.URL.Path == slotTestAccountPath:
		writeJSON(w, f.replaceIdentity(slotTestAccount))
	case r.Method == http.MethodGet && r.URL.Path == workloadFenceDeployPath:
		f.pointReads.Add(1)
		if f.deployment == nil {
			writeSlotStatus(w, http.StatusNotFound, []byte(slotTestNotFound))
			return
		}
		f.changed = f.behavior.changeOnPointRead
		writeJSON(w, string(f.deployment))
	case r.Method == http.MethodPost && r.URL.Path == slotTestCollection:
		f.posts.Add(1)
		checkWorkloadFenceRequest(t, r, http.MethodPost, slotTestCollection)
		if r.Header.Get("Audit-ID") != f.intent.AuditID || r.Header.Get("Idempotency-Key") != "" {
			t.Error("wrong physical CREATE correlation")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(body), f.intent.Secret) {
			t.Error("could not read safe CREATE payload")
		}
		var request dormantDeployment
		if err := json.Unmarshal(body, &request); err != nil ||
			request.APIVersion != "apps/v1" || request.Kind != "Deployment" ||
			request.Metadata.Namespace != "account-a" || request.Metadata.Name != "worker" ||
			request.Spec.Template.Spec.ServiceAccountName != slotTestApplication ||
			request.Metadata.Annotations[WorkloadSlotIntentAnnotation] != f.marker ||
			!strings.Contains(string(body), `"replicas":0`) {
			t.Error("wrong dormant Deployment payload")
		}
		f.deployment = []byte(strings.Replace(string(body), `"metadata":{`, `"metadata":{"uid":"deployment-a","resourceVersion":"41",`, 1))
		if f.behavior.loseReply {
			panic(http.ErrAbortHandler)
		}
		if f.behavior.conflict {
			writeSlotStatus(w, http.StatusConflict, []byte(slotTestConflict))
			return
		}
		writeSlotStatus(w, http.StatusCreated, f.deployment)
	default:
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
	}
}

func (f *workloadSlotFixture) replaceIdentity(payload string) string {
	if f.changed == "" {
		return payload
	}
	return strings.Replace(payload, f.changed, "replacement-uid", 1)
}

func writeSlotStatus(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (f *workloadSlotFixture) audit(writer string, uid UID, status int) WorkloadSlotCreateAudit {
	annotation, _ := json.Marshal(WorkloadSlotCreateAuditRecord{
		Namespace: "account-a", NamespaceUID: "namespace-a", Name: "worker",
		ServiceAccount: slotTestApplication, ServiceAccountUID: "sa-a", IntentMarker: f.marker, CandidateUID: uid,
	})
	raw, _ := json.Marshal(map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": f.intent.AuditID,
		"stage": "ResponseComplete", "verb": "create", "requestURI": slotTestCollection,
		"requestReceivedTimestamp": "2026-12-15T12:00:00Z", "stageTimestamp": "2026-12-15T12:00:01Z",
		"user":           map[string]string{"username": writer, "uid": "writer-uid"},
		"objectRef":      map[string]string{"resource": "deployments", "apiGroup": "apps", "apiVersion": "v1", "namespace": "account-a"},
		"responseStatus": map[string]int{"code": status},
		"annotations":    map[string]string{slotTestWebhook + "/" + WorkloadSlotCreateAuditAnnotation: string(annotation)},
	})
	return WorkloadSlotCreateAudit{Writer: slotTestWriter, WriterUID: "writer-uid", Webhook: slotTestWebhook,
		Read: func(context.Context, string, string, string) ([]byte, error) { return raw, nil }}
}
