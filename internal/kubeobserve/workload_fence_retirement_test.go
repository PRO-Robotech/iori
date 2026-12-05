// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestWorkloadFenceRetirementMutatesOnlyScaleAndCommand(t *testing.T) {
	plan := pinnedFenceRetirementPlan()
	const expected = `[{"op":"test","path":"/metadata/uid","value":"deployment-a"},` +
		`{"op":"test","path":"/metadata/resourceVersion","value":"31"},` +
		`{"op":"test","path":"/metadata/annotations/iori.pro-robotech.io~1workload-gate","value":"` + testFenceGateOpen + `"},` +
		`{"op":"test","path":"/metadata/annotations/iori.pro-robotech.io~1workload-command","value":"` + testFencePreviousCommand + `"},` +
		`{"op":"replace","path":"/spec/replicas","value":0},` +
		`{"op":"replace","path":"/metadata/annotations/iori.pro-robotech.io~1workload-command","value":"` + testFenceCommand + `"}]`
	var patches atomic.Int32
	backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			servePinnedFenceRead(t, w, r, pinnedFenceAccount, pinnedFenceDeployment(workloadFenceInitial))
			return
		}
		patches.Add(1)
		checkWorkloadFenceRequest(t, r, http.MethodPatch, workloadFenceDeployPath)
		if r.Header.Get("Content-Type") != "application/json-patch+json" {
			t.Errorf("unexpected media type %q", r.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != expected {
			t.Errorf("patch = %s, want %s (read error %v)", body, expected, err)
		}
		writeJSON(w, retiredFenceDeployment(`{"observedGeneration":3,"replicas":1}`))
	}, nil)
	if err := backend.Apply(t.Context(), plan); err != nil || patches.Load() != 1 {
		t.Fatalf("Apply() = %v, PATCH requests = %d", err, patches.Load())
	}
}

func TestWorkloadFenceRejectsInvalidRetirementBeforeRequest(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*WorkloadFence, *workloadfence.Patch)
	}{
		{name: "nonzero replicas", mutate: func(_ *WorkloadFence, p *workloadfence.Patch) { p.Workload.Replicas = 1 }},
		{name: "template", mutate: func(_ *WorkloadFence, p *workloadfence.Patch) { p.Workload.Template = json.RawMessage(`{}`) }},
		{name: "before first rendering", mutate: func(_ *WorkloadFence, p *workloadfence.Patch) { p.Before.Command = "none" }},
		{name: "unpinned slot", mutate: func(r *WorkloadFence, _ *workloadfence.Patch) { r.slot = nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				http.Error(w, "unexpected request", http.StatusInternalServerError)
			}, nil)
			plan := pinnedFenceRetirementPlan()
			tt.mutate(backend, &plan)
			if err := backend.Apply(t.Context(), plan); !errors.Is(err, workloadfence.ErrInvalid) || requests.Load() != 0 {
				t.Fatalf("Apply() = %v, requests = %d", err, requests.Load())
			}
		})
	}
}

func TestWorkloadFenceRejectsRetirementResponseWithNonzeroDesiredScale(t *testing.T) {
	backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			servePinnedFenceRead(t, w, r, pinnedFenceAccount, pinnedFenceDeployment(workloadFenceInitial))
			return
		}
		checkWorkloadFenceRequest(t, r, http.MethodPatch, workloadFenceDeployPath)
		writeJSON(w, strings.Replace(retiredFenceDeployment(`{"observedGeneration":4}`), `"replicas":0`, `"replicas":1`, 1))
	}, nil)
	if err := backend.Apply(t.Context(), pinnedFenceRetirementPlan()); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("Apply() = %v", err)
	}
}

func TestWorkloadFenceReadRetirementRequiresCurrentControllerObservation(t *testing.T) {
	const observed = `{"observedGeneration":4}`
	for _, tt := range []struct {
		name   string
		status string
		change func(string) string
		want   error
	}{
		{name: "observed, zero counters omitted", status: observed},
		{name: "observed, explicit zero counters", status: `{"observedGeneration":4,"replicas":0,"updatedReplicas":0,"readyReplicas":0,"availableReplicas":0,"unavailableReplicas":0,"terminatingReplicas":0}`},
		{name: "missing status", want: workloadfence.ErrUnavailable},
		{name: "status generation missing", status: `{}`, want: workloadfence.ErrUnavailable},
		{name: "older observation", status: `{"observedGeneration":3}`, want: workloadfence.ErrUnavailable},
		{name: "future observation", status: `{"observedGeneration":5}`, want: workloadfence.ErrUnavailable},
		{name: "missing deployment generation", status: observed, change: strings.NewReplacer(`"generation":4,`, ``).Replace, want: workloadfence.ErrUnavailable},
		{name: "nonzero scale", status: observed, change: strings.NewReplacer(`"replicas":0`, `"replicas":1`).Replace, want: workloadfence.ErrUnavailable},
		{name: "active replicas", status: `{"observedGeneration":4,"replicas":1}`, want: workloadfence.ErrUnavailable},
		{name: "updated replicas", status: `{"observedGeneration":4,"updatedReplicas":1}`, want: workloadfence.ErrUnavailable},
		{name: "ready replicas", status: `{"observedGeneration":4,"readyReplicas":1}`, want: workloadfence.ErrUnavailable},
		{name: "available replicas", status: `{"observedGeneration":4,"availableReplicas":1}`, want: workloadfence.ErrUnavailable},
		{name: "unavailable replicas", status: `{"observedGeneration":4,"unavailableReplicas":1}`, want: workloadfence.ErrUnavailable},
		{name: "terminating replicas", status: `{"observedGeneration":4,"terminatingReplicas":1}`, want: workloadfence.ErrUnavailable},
		{name: "unreadable replicas", status: `{"observedGeneration":4,"replicas":null}`, want: workloadfence.ErrUnavailable},
		{name: "negative replicas", status: `{"observedGeneration":4,"replicas":-1}`, want: workloadfence.ErrUnavailable},
		{name: "different gate", status: observed, change: strings.NewReplacer(testFenceGateOpen, testFenceGateClosed).Replace, want: workloadfence.ErrStale},
		{name: "different command", status: observed, change: strings.NewReplacer(testFenceCommand, testFencePreviousCommand).Replace, want: workloadfence.ErrStale},
		{name: "different deployment lifetime", status: observed, change: strings.NewReplacer(`"deployment-a"`, `"deployment-b"`).Replace, want: workloadfence.ErrUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			deployment := retiredFenceDeployment(tt.status)
			if tt.change != nil {
				deployment = tt.change(deployment)
			}
			backend := newPinnedTestWorkloadFence(t, func(w http.ResponseWriter, r *http.Request) {
				servePinnedFenceRead(t, w, r, pinnedFenceAccount, deployment)
			}, nil)
			plan := pinnedFenceRetirementPlan()
			expected := plan.Before
			expected.Command = plan.Command
			got, err := backend.ReadRetirement(t.Context(), expected)
			if tt.want != nil {
				if !errors.Is(err, tt.want) || got != (workloadfence.ObjectState{}) {
					t.Fatalf("ReadRetirement() = %#v, %v, want no evidence and %v", got, err, tt.want)
				}
				return
			}
			expected.ResourceVersion = "32"
			if err != nil || got != expected {
				t.Fatalf("ReadRetirement() = %#v, %v, want %#v", got, err, expected)
			}
		})
	}
}

func pinnedFenceRetirementPlan() workloadfence.Patch {
	plan := pinnedFencePlan()
	plan.Workload = &workloadfence.WorkloadChange{Retire: true}
	return plan
}

func retiredFenceDeployment(status string) string {
	raw := strings.NewReplacer(`"31"`, `"32","generation":4`, `"replicas":1`, `"replicas":0`, testFencePreviousCommand, testFenceCommand).
		Replace(pinnedFenceDeployment(workloadFenceInitial))
	if status != "" {
		raw = strings.TrimSuffix(raw, "}") + `,"status":` + status + `}`
	}
	return raw
}
