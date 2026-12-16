// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	pinnedFenceAccountPath = workloadFenceNamespacePath + "/serviceaccounts/app-a"
	pinnedFenceAccount     = `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"app-a","namespace":"account-a","uid":"sa-a","resourceVersion":"29"}}`
	pinnedFenceLabels      = `"app":"worker","scope":"environment-a"`
	pinnedFenceSelector    = `"selector":{"matchLabels":{` + pinnedFenceLabels + `}}`
)

func TestWorkloadFencePinsNamespaceAndServiceAccountAroundDeployment(t *testing.T) {
	requests := make(chan string, 12)
	namespaceStarted, accountStarted := make(chan struct{}), make(chan struct{})
	var namespaceReads, accountReads atomic.Int32
	plan := pinnedFencePlan()
	backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.URL.Path
		if r.Method == http.MethodPatch {
			checkWorkloadFenceRequest(t, r, http.MethodPatch, workloadFenceDeployPath)
			writeJSON(w, pinnedFenceDeployment(workloadFenceApplied(plan)))
			return
		}
		var other <-chan struct{}
		switch r.URL.Path {
		case workloadFenceNamespacePath:
			if namespaceReads.Add(1) == 1 {
				close(namespaceStarted)
				other = accountStarted
			}
		case pinnedFenceAccountPath:
			if accountReads.Add(1) == 1 {
				close(accountStarted)
				other = namespaceStarted
			}
		}
		if other != nil {
			select {
			case <-other:
			case <-r.Context().Done():
				t.Error("opening Namespace and ServiceAccount reads must overlap")
				return
			}
		}
		servePinnedFenceRead(t, w, r, pinnedFenceAccount, pinnedFenceDeployment(workloadFenceInitial))
	}, nil)
	if err := backend.Apply(t.Context(), plan); err != nil {
		t.Fatal(err)
	}
	var actual []string
	for len(requests) != 0 {
		actual = append(actual, <-requests)
	}
	want := []string{
		"GET " + workloadFenceNamespacePath, "GET " + pinnedFenceAccountPath, "GET " + workloadFenceDeployPath,
		"GET " + pinnedFenceAccountPath, "GET " + workloadFenceNamespacePath, "PATCH " + workloadFenceDeployPath,
		"GET " + pinnedFenceAccountPath, "GET " + workloadFenceNamespacePath,
	}
	if len(actual) == len(want) {
		slices.Sort(actual[:2])
	}
	if !slices.Equal(actual, want) {
		t.Fatalf("unexpected order of Deployment and identity checks: %v", actual)
	}
}

func TestWorkloadFenceRequiresTheExactCreationMarkerBeforePatch(t *testing.T) {
	plan := pinnedFencePlan()
	marker := "sha256:" + strings.Repeat("a", 64)
	provenance := func(deployment string) string {
		fields := `"annotations":{"` + WorkloadSlotIntentAnnotation + `":"` + marker + `","` +
			WorkloadSlotNamespaceUIDAnnotation + `":"` + plan.Before.Object.NamespaceUID + `","` +
			WorkloadSlotServiceAccountUIDAnnotation + `":"sa-a",`
		return strings.Replace(pinnedFenceDeployment(deployment), `"annotations":{`, fields, 1)
	}
	live := provenance(workloadFenceInitial)
	for _, tc := range []struct {
		name, deployment string
		wantPatch        int32
	}{
		{"confirmed creation", live, 1},
		{"same name and replacement UID", strings.Replace(live, `"uid":"deployment-a"`, `"uid":"replacement"`, 1), 0},
		{"different creation intent", strings.Replace(live, marker, "sha256:"+strings.Repeat("b", 64), 1), 0},
		{"wrong creation namespace", strings.Replace(live, WorkloadSlotNamespaceUIDAnnotation+`":"`+plan.Before.Object.NamespaceUID, WorkloadSlotNamespaceUIDAnnotation+`":"other-ns`, 1), 0},
		{"wrong creation ServiceAccount", strings.Replace(live, WorkloadSlotServiceAccountUIDAnnotation+`":"sa-a`, WorkloadSlotServiceAccountUIDAnnotation+`":"other-sa`, 1), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var patches atomic.Int32
			_, config := testReader(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					patches.Add(1)
					checkWorkloadFenceRequest(t, r, http.MethodPatch, workloadFenceDeployPath)
					writeJSON(w, provenance(workloadFenceApplied(plan)))
					return
				}
				servePinnedFenceRead(t, w, r, pinnedFenceAccount, tc.deployment)
			}, nil)
			backend, err := NewWorkloadFence(WorkloadFenceConfig{Config: config, Object: plan.Before.Object,
				SlotIdentity: pinnedFenceSlot(), CreationMarker: marker})
			if err != nil {
				t.Fatal(err)
			}
			err = backend.Apply(t.Context(), plan)
			if (tc.wantPatch == 0 && !errors.Is(err, workloadfence.ErrUnavailable)) ||
				(tc.wantPatch != 0 && err != nil) || patches.Load() != tc.wantPatch {
				t.Fatalf("protected patch outcome = %v, patches=%d, want %d patches", err, patches.Load(), tc.wantPatch)
			}
		})
	}
}

func TestWorkloadFenceRejectsChangedSlotBeforePatch(t *testing.T) {
	active := pinnedFenceDeployment(workloadFenceInitial)
	for _, tc := range []struct {
		name       string
		deployment string
		account    string
		secondRead bool
	}{
		{name: "ServiceAccount replaced", account: strings.Replace(pinnedFenceAccount, `"sa-a"`, `"sa-b"`, 1)},
		{name: "ServiceAccount replaced during Deployment read", account: strings.Replace(pinnedFenceAccount, `"sa-a"`, `"sa-b"`, 1), secondRead: true},
		{name: "ServiceAccount deleting", account: strings.Replace(pinnedFenceAccount, `"resourceVersion"`, `"deletionTimestamp":"2026-12-05T12:00:00Z","resourceVersion"`, 1)},
		{name: "ServiceAccount has wrong owner namespace", account: strings.Replace(pinnedFenceAccount, `"account-a"`, `"account-b"`, 1)},
		{name: "Deployment selector unbound", deployment: strings.Replace(active, pinnedFenceSelector+",", "", 1)},
		{name: "Deployment selector label changed", deployment: strings.Replace(active, `"scope":"environment-a"`, `"scope":"environment-b"`, 1)},
		{name: "Deployment selector label added", deployment: strings.Replace(active, pinnedFenceSelector, `"selector":{"matchLabels":{`+pinnedFenceLabels+`,"extra":"value"}}`, 1)},
		{name: "Deployment selector expression added", deployment: strings.Replace(active, pinnedFenceSelector, `"selector":{"matchLabels":{`+pinnedFenceLabels+`},"matchExpressions":[{"key":"another","operator":"Exists"}]}`, 1)},
		{name: "Deployment template wrong ServiceAccount", deployment: strings.Replace(active, `"serviceAccountName":"app-a"`, `"serviceAccountName":"app-b"`, 1)},
		{name: "Deployment template missing selector label", deployment: strings.Replace(active, `"template":{"metadata":{"labels":{`+pinnedFenceLabels, `"template":{"metadata":{"labels":{"app":"worker"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var accountReads, patches atomic.Int32
			backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					patches.Add(1)
					http.Error(w, "unexpected mutation", http.StatusInternalServerError)
					return
				}
				account, deployment := pinnedFenceAccount, active
				if r.URL.Path == pinnedFenceAccountPath && tc.account != "" && (accountReads.Add(1) > 1 || !tc.secondRead) {
					account = tc.account
				}
				if tc.deployment != "" {
					deployment = tc.deployment
				}
				servePinnedFenceRead(t, w, r, account, deployment)
			}, nil)
			if err := backend.Apply(t.Context(), pinnedFencePlan()); !errors.Is(err, workloadfence.ErrUnavailable) || patches.Load() != 0 {
				t.Fatalf("Apply() must refuse an unpinned slot before PATCH, got %v", err)
			}
		})
	}
}

func TestWorkloadFenceRejectsUnboundProposedTemplateBeforeRequest(t *testing.T) {
	for _, tt := range []struct {
		name     string
		template string
	}{
		{name: "wrong ServiceAccount", template: strings.Replace(pinnedFenceTemplate(workloadFenceTemplate), `"app-a"`, `"app-b"`, 1)},
		{name: "missing ServiceAccount", template: strings.Replace(pinnedFenceTemplate(workloadFenceTemplate), `"serviceAccountName":"app-a",`, "", 1)},
		{name: "conflicting ServiceAccount alias", template: strings.Replace(pinnedFenceTemplate(workloadFenceTemplate), `"serviceAccountName":"app-a",`, `"serviceAccountName":"app-a","serviceAccount":"app-b",`, 1)},
		{name: "missing selector label", template: strings.Replace(pinnedFenceTemplate(workloadFenceTemplate), `,"scope":"environment-a"`, "", 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				http.Error(w, "unexpected request", http.StatusInternalServerError)
			}, nil)
			plan := pinnedFencePlan()
			plan.Workload.Template = json.RawMessage(tt.template)
			if err := backend.Apply(t.Context(), plan); !errors.Is(err, workloadfence.ErrInvalid) || requests.Load() != 0 {
				t.Fatalf("Apply() = %v, requests = %d", err, requests.Load())
			}
		})
	}
}

func TestWorkloadFenceAllowsDormantBootstrapTemplate(t *testing.T) {
	withoutAccount := strings.Replace(pinnedFenceDeployment(workloadFenceInitial), `"serviceAccountName":"app-a",`, "", 1)
	for _, tc := range []struct {
		name     string
		change   func(string) string
		accepted bool
	}{
		{name: "unassigned dormant bootstrap", accepted: true, change: strings.NewReplacer(`"replicas":1`, `"replicas":0`, testFencePreviousCommand, "none").Replace},
		{name: "dormant with default ServiceAccount", accepted: true, change: strings.NewReplacer(`"replicas":1`, `"replicas":0`, testFencePreviousCommand, "none", `"containers":`, `"serviceAccountName":"default","containers":`).Replace},
		{name: "zero replicas after a command", change: strings.NewReplacer(`"replicas":1`, `"replicas":0`).Replace},
		{name: "running initial template", change: strings.NewReplacer(testFencePreviousCommand, "none").Replace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				servePinnedFenceRead(t, w, r, pinnedFenceAccount, tc.change(withoutAccount))
			}, nil)
			state, err := backend.Read(t.Context())
			if tc.accepted && (err != nil || state.Command != "none") || !tc.accepted && !errors.Is(err, workloadfence.ErrUnavailable) {
				t.Fatalf("Read() = %#v, %v, accepted = %v", state, err, tc.accepted)
			}
		})
	}
}

func TestWorkloadFenceValidatesAndCopiesConfiguredSlotIdentity(t *testing.T) {
	for _, mutate := range []func(*WorkloadSlotIdentity){
		func(slot *WorkloadSlotIdentity) { slot.ServiceAccount = "app/path" },
		func(slot *WorkloadSlotIdentity) { slot.ServiceAccountUID = "" },
		func(slot *WorkloadSlotIdentity) { slot.SelectorLabels = nil },
		func(slot *WorkloadSlotIdentity) { slot.SelectorLabels["escaped?label"] = "invalid" },
	} {
		_, config := testReader(t, http.NotFound, nil)
		slot := pinnedFenceSlot()
		mutate(slot)
		backend, err := NewWorkloadFence(WorkloadFenceConfig{Config: config, Object: pinnedFencePlan().Before.Object, SlotIdentity: slot})
		if backend != nil || !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid slot configuration accepted, got %v", err)
		}
	}
	slot := pinnedFenceSlot()
	backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
		servePinnedFenceRead(t, w, r, pinnedFenceAccount, pinnedFenceDeployment(workloadFenceInitial))
	}, slot)
	slot.ServiceAccount = "different"
	slot.SelectorLabels["scope"] = "different"
	if got, err := backend.Read(t.Context()); err != nil || got != pinnedFencePlan().Before {
		t.Fatalf("the configured slot changed after installation: %v", err)
	}
}

func pinnedFencePlan() workloadfence.Patch {
	plan := testWorkloadFencePatch()
	plan.Workload.Template = json.RawMessage(pinnedFenceTemplate(workloadFenceTemplate))
	return plan
}

func pinnedFenceSlot() *WorkloadSlotIdentity {
	return &WorkloadSlotIdentity{ServiceAccount: "app-a", ServiceAccountUID: "sa-a", SelectorLabels: map[string]string{"app": "worker", "scope": "environment-a"}}
}

func pinnedFenceDeployment(raw string) string {
	return strings.Replace(pinnedFenceTemplate(raw), `"spec":{"replicas":`, `"spec":{`+pinnedFenceSelector+`,"replicas":`, 1)
}

func pinnedFenceTemplate(raw string) string {
	return strings.NewReplacer(`"app":"worker"`, pinnedFenceLabels, `"containers":`, `"serviceAccountName":"app-a","containers":`).Replace(raw)
}

func newPinnedTestWorkloadFence(t *testing.T, handler http.HandlerFunc, slot *WorkloadSlotIdentity) *WorkloadFence {
	t.Helper()
	_, config := testReader(t, handler, nil)
	if slot == nil {
		slot = pinnedFenceSlot()
	}
	backend, err := NewWorkloadFence(WorkloadFenceConfig{Config: config, Object: pinnedFencePlan().Before.Object, SlotIdentity: slot})
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

func servePinnedFenceRead(t *testing.T, w http.ResponseWriter, r *http.Request, account, deployment string) {
	t.Helper()
	if r.URL.Path == pinnedFenceAccountPath {
		checkWorkloadFenceRequest(t, r, http.MethodGet, pinnedFenceAccountPath)
		writeJSON(w, account)
		return
	}
	if !serveWorkloadFenceRead(t, w, r, deployment) {
		t.Errorf("unexpected request %s at %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}
