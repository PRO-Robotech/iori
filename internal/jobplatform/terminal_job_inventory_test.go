// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const otherInventoryPod = "2d35e459-9c9e-4a09-aa7d-322e7539da97"

func TestObserveTerminalJobInventoryBindsBothSnapshotsToExactLineage(t *testing.T) {
	for _, finished := range []bool{true, false} {
		name := "failed"
		if finished {
			name = "succeeded"
		}
		t.Run(name, func(t *testing.T) {
			f, runtime := terminalInventoryFixture(t)
			f.entry.FenceClaimed = finished
			if !finished {
				f.podBody = editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
					labels := metadata["labels"].(map[string]any)
					delete(labels, "job-name")
					delete(labels, "controller-uid")
				})
				f.job.Succeeded, f.job.Failed = 0, 1
				f.job.Conditions = []kubeobserve.JobCondition{{Type: "Failed", Status: "True", LastTransitionTime: f.job.CompletionTime}}
				f.job.CompletionTime = nil
				f.podBody = inventoryStatus(t, f.podBody, kubeobserve.PodFailed)
				f.event = terminalPodAudit(t, f.podBody, runtime.PodCreator, f.pod.UID, f.job.Namespace)
			}
			unrelated := editInventoryPod(t, f.podBody, func(pod, metadata map[string]any) {
				metadata["name"], metadata["uid"] = "other-pod", otherInventoryPod
				delete(metadata, "ownerReferences")
				metadata["labels"] = runtime.Labels
				pod["status"] = map[string]string{"phase": "Running"}
			})
			pages := inventoryPages(t, f, []inventoryPage{
				{version: "50", next: "page+two/=", pods: [][]byte{unrelated}},
				{version: "50", token: "page+two/=", pods: [][]byte{f.podBody}},
				{version: "54", pods: [][]byte{unrelated, f.podBody}},
			})
			result, err := f.reader(t, runtime).ObserveInventory(t.Context(), f.entry.Ticket, f.entry.Object, f.job)
			if err != nil {
				t.Fatal(err)
			}
			if result.OpeningPodListVersion != "50" || result.ClosingPodListVersion != "54" || result.FenceClaimed != finished ||
				result.Lineage.Job.UID != f.job.UID || result.Lineage.Job.ResourceVersion != f.job.ResourceVersion ||
				result.Lineage.Birth.Pod.UID != f.pod.UID || result.Lineage.Birth.Pod.ResourceVersion != f.pod.ResourceVersion ||
				result.Lineage.Birth.Pod.Phase != singleTerminalJobPodPhase(f.job) || result.Lineage.Birth.AuditID != terminalAuditID ||
				result.Lineage.Launch.ManifestDigest != f.entry.Admission.ManifestDigest || f.entryReads != 2 ||
				f.jobReads.Load() != 2 || pages.Load() != 3 {
				t.Fatal("inventory did not bind both complete snapshots to the exact terminal Pod, Job, enrollment and approval")
			}
		})
	}
}

func TestObserveTerminalJobInventoryRejectsUncertainEvidence(t *testing.T) {
	type change func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage
	for _, test := range []struct {
		name   string
		change change
	}{
		{"missing retained Pod", func(_ *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods = nil
			return pages
		}},
		{"pending child", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods[0] = inventoryStatus(t, f.podBody, kubeobserve.PodPending)
			return pages
		}},
		{"unknown child", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods[0] = inventoryStatus(t, f.podBody, kubeobserve.PodUnknown)
			return pages
		}},
		{"child outcome disagrees with Job", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods[0] = inventoryStatus(t, f.podBody, kubeobserve.PodFailed)
			return pages
		}},
		{"deleting retained Pod", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods[0] = editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
				metadata["deletionTimestamp"] = "2026-01-02T03:04:05Z"
			})
			return pages
		}},
		{"running sibling in a later page without labels", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			sibling := editInventoryPod(t, f.podBody, func(pod, metadata map[string]any) {
				metadata["name"], metadata["uid"] = "other-pod", otherInventoryPod
				delete(metadata, "labels")
				pod["status"] = map[string]string{"phase": "Running"}
			})
			pages[0].next = "next"
			return append(pages[:1], inventoryPage{version: "50", token: "next", pods: [][]byte{sibling}})
		}},
		{"label claimant has no direct owner", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			claimant := editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
				metadata["name"], metadata["uid"] = "other-pod", otherInventoryPod
				delete(metadata, "ownerReferences")
			})
			pages[0].pods = append(pages[0].pods, claimant)
			return pages
		}},
		{"same-name Job owner with replacement UID", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods[0] = editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
				metadata["ownerReferences"].([]any)[0].(map[string]any)["uid"] = otherInventoryPod
			})
			return pages
		}},
		{"exact owner but conflicting canonical controller UID", changeInventoryLabel(t, "batch.kubernetes.io/controller-uid", otherInventoryPod)},
		{"exact owner but conflicting canonical Job name", changeInventoryLabel(t, "batch.kubernetes.io/job-name", "other-job")},
		{"exact owner but missing canonical controller UID", changeInventoryLabel(t, "batch.kubernetes.io/controller-uid", nil)},
		{"exact owner but missing canonical Job name", changeInventoryLabel(t, "batch.kubernetes.io/job-name", nil)},
		{"exact owner but conflicting legacy controller UID", changeInventoryLabel(t, "controller-uid", otherInventoryPod)},
		{"exact owner but empty legacy Job name", changeInventoryLabel(t, "job-name", "")},
		{"earlier failed attempt absent from current list", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			f.job.Failed = 1
			return pages
		}},
		{"Job still tracks a terminating attempt", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			f.job.Terminating = 1
			return pages
		}},
		{"Job still tracks an uncounted attempt", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			f.job.UncountedPods = 1
			return pages
		}},
		{"same-name Pod replaced after opening list", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[1].pods[0] = editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
				metadata["uid"] = otherInventoryPod
			})
			return pages
		}},
		{"Pod changed version after opening list", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[1].pods[0] = editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
				metadata["resourceVersion"] = "51"
			})
			return pages
		}},
		{"continuation revision changed", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].pods, pages[0].next = nil, "next"
			return append(pages[:1], inventoryPage{version: "51", token: "next", pods: [][]byte{f.podBody}})
		}},
		{"expired continuation", func(_ *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			pages[0].next = "next"
			return append(pages[:1], inventoryPage{token: "next", status: http.StatusGone})
		}},
		{"Job changed before final read", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			f.closingJobVersion = "55"
			return pages
		}},
		{"fence claim changed after opening read", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			changed := f.entry
			changed.FenceClaimed = true
			f.closingEntry = &changed
			return pages
		}},
		{"trusted admission pinned a different manifest", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			f.entry.Admission.ManifestDigest = jobDigest
			return pages
		}},
		{"missing sealed Pod birth evidence", func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
			f.event = nil
			return pages
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, runtime := terminalInventoryFixture(t)
			observation := f.job
			pages := []inventoryPage{{version: "50", pods: [][]byte{f.podBody}}, {version: "54", pods: [][]byte{f.podBody}}}
			inventoryPages(t, f, test.change(f, pages))
			result, err := f.reader(t, runtime).ObserveInventory(t.Context(), f.entry.Ticket, f.entry.Object, observation)
			if result != nil || !errors.Is(err, jobledger.ErrUnavailable) {
				t.Fatalf("returned inventory=%t and error=%v, want unavailable evidence", result != nil, err)
			}
		})
	}
}

func changeInventoryLabel(t *testing.T, key string, value any) func(*terminalLineageFixture, []inventoryPage) []inventoryPage {
	t.Helper()
	return func(f *terminalLineageFixture, pages []inventoryPage) []inventoryPage {
		pages[0].pods[0] = editInventoryPod(t, f.podBody, func(_, metadata map[string]any) {
			labels := metadata["labels"].(map[string]any)
			if value == nil {
				delete(labels, key)
			} else {
				labels[key] = value
			}
		})
		return pages
	}
}

type inventoryPage struct {
	version, next, token string
	pods                 [][]byte
	status               int
}

func inventoryPages(t *testing.T, f *terminalLineageFixture, pages []inventoryPage) *atomic.Int32 {
	t.Helper()
	reads := new(atomic.Int32)
	f.list = func(w http.ResponseWriter, req *http.Request) {
		index := int(reads.Add(1)) - 1
		if index >= len(pages) {
			t.Error("unexpected extra Pod LIST")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		page, query := pages[index], req.URL.Query()
		if query.Get("limit") != "64" || query.Get("continue") != page.token || (page.token == "" && len(query) != 1) ||
			(page.token != "" && len(query) != 2) {
			t.Errorf("expected an unfiltered, bounded Pod LIST, got %s", req.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if page.status != 0 {
			w.WriteHeader(page.status)
			return
		}
		items := make([]json.RawMessage, len(page.pods))
		for i, pod := range page.pods {
			items[i] = pod
		}
		_, _ = w.Write(mustJSON(t, map[string]any{"kind": "PodList", "apiVersion": "v1", "items": items,
			"metadata": map[string]string{"resourceVersion": page.version, "continue": page.next}}))
	}
	return reads
}

func terminalInventoryFixture(t *testing.T) (*terminalLineageFixture, deploymentrender.JobPodRuntime) {
	t.Helper()
	ticket, approved, podBody, runtime := terminalApprovalFixture(t)
	completed := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	return &terminalLineageFixture{
		entry: jobledger.Entry{Ticket: ticket, State: jobledger.Created, Object: jobledger.Physical{Kind: jobledger.PhysicalRun, UID: nativeTemplateJobUID},
			Admission: jobledger.PolicyAdmission{Gate: approved.Selection.Gate, PolicyGeneration: 3, PolicyID: "trusted", PolicyRevision: "rev-1",
				PolicyDigest: jobDigest, ManifestDigest: approved.ManifestDigest, UsableUntil: completed}},
		job: kubeobserve.JobObservation{Name: ticket.Slot.Name, Namespace: ticket.Slot.Namespace, UID: nativeTemplateJobUID,
			NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID), ResourceVersion: "42", Suspend: new(bool), Succeeded: 1,
			CompletionTime: &completed, Conditions: []kubeobserve.JobCondition{{Type: "Complete", Status: "True"}}},
		pod: TerminalJobPodIdentity{Name: "terminal-pod", UID: terminalPodUID, ResourceVersion: "40"}, plan: approved,
		podBody: podBody, event: terminalPodAudit(t, podBody, runtime.PodCreator, terminalPodUID, ticket.Slot.Namespace),
	}, runtime
}

func inventoryStatus(t *testing.T, body []byte, phase kubeobserve.PodPhase) []byte {
	t.Helper()
	return editInventoryPod(t, body, func(pod, _ map[string]any) {
		pod["status"] = map[string]kubeobserve.PodPhase{"phase": phase}
	})
}

func editInventoryPod(t *testing.T, body []byte, edit func(pod, metadata map[string]any)) []byte {
	t.Helper()
	var pod map[string]any
	if err := json.Unmarshal(body, &pod); err != nil {
		t.Fatal(err)
	}
	edit(pod, pod["metadata"].(map[string]any))
	return mustJSON(t, pod)
}
