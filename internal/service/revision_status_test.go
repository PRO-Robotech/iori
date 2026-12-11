// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRevisionStatusFreshnessAndPrecedence(t *testing.T) {
	observed := time.Date(2026, time.December, 4, 14, 0, 0, 0, time.UTC)
	activated := observed.Add(-time.Second)
	target := &store.Snapshot{Revision: 18, CreatedAt: activated.Add(-time.Minute)}
	active := &store.AssignmentRecord{
		Generation: 3, ControllerSubjectID: "svc-0123456789abcdefg", RequestedAt: activated.Add(-time.Second),
		ActivatedAt: &activated, ActivatedBoundary: &activated,
	}
	ready := statusFixture(18, 2, observed)
	ready.Complete = true
	contradiction := statusFixture(17, 3, observed.Add(time.Second))
	terminal := statusFixture(18, 4, observed.Add(2*time.Second))
	terminal.Terminal = true
	state := store.RevisionStatusState{
		Assignment: store.AssignmentState{Current: target, Latest: active, Active: active},
		Target:     target,
	}
	for _, test := range []struct {
		name                    string
		now                     time.Time
		last, verified, dispute *store.StatusObservation
		state, result           string
		endpoint, contradicting bool
		workloadPending         bool
	}{
		{name: "before first deadline", now: activated.Add(statusFreshness - time.Millisecond), state: "waiting_first_report", result: "wait"},
		{name: "at first deadline", now: activated.Add(statusFreshness), state: "first_report_overdue", result: "wait"},
		{name: "before observation deadline", now: observed.Add(statusFreshness - time.Millisecond), last: ready, verified: ready, state: "ready", result: "ready", endpoint: true},
		{name: "pending workload retirement overrides complete", now: observed, last: ready, verified: ready, state: "partial", result: "wait", workloadPending: true},
		{name: "at observation deadline", now: observed.Add(statusFreshness), last: ready, verified: ready, state: "stale", result: "wait"},
		{name: "fresh contradiction after readiness expires", now: observed.Add(statusFreshness), last: ready, verified: ready, dispute: contradiction, state: "partial", result: "wait", contradicting: true},
		{name: "at contradiction deadline", now: contradiction.ObservedAt.Add(statusFreshness), last: ready, verified: ready, dispute: contradiction, state: "stale", result: "wait"},
		{name: "terminal above fresh contradiction", now: terminal.ReceivedAt, last: terminal, verified: ready, dispute: contradiction, state: "needs_intervention", result: "attempt_failed", contradicting: true},
		{name: "expired terminal remains failed", now: terminal.ObservedAt.Add(statusFreshness), last: terminal, verified: ready, state: "stale", result: "attempt_failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := state
			state.Last, state.LastVerified, state.Contradiction = test.last, test.verified, test.dispute
			if test.workloadPending {
				state.Assignment.WorkloadRetirements = []store.WorkloadRetirement{{ComponentID: "worker", ComponentKind: "worker", RemovedAtRevision: 18}}
			}
			view, err := projectRevisionStatus(state, "usable", test.now)
			if err != nil {
				t.Fatal(err)
			}
			if view.State != test.state || view.Result != test.result || (view.ContradictingObservation != nil) != test.contradicting {
				t.Fatalf("unexpected status: %v", view)
			}
			for _, component := range append(view.LastObservation.GetComponents(), view.LastVerified.GetComponents()...) {
				if (component.VerifiedEndpoint != nil) != test.endpoint {
					t.Fatalf("unexpected endpoint presence: %v", view)
				}
			}
			if (view.RecordedOutcome != nil) != (test.result == "attempt_failed") {
				t.Fatalf("unexpected recorded outcome: %v", view)
			}
			if test.workloadPending && (len(view.Diagnostics) != 1 || view.Diagnostics[0].GetCode() != "WORKLOAD_RETIREMENT_PENDING") {
				t.Fatalf("missing pending workload diagnostic: %v", view.GetDiagnostics())
			}
			if test.last == nil && (!view.FirstObservationStartedAt.AsTime().Equal(activated) ||
				!view.FirstObservationDueAt.AsTime().Equal(activated.Add(statusFreshness))) {
				t.Fatalf("unexpected first-report timer: %v", view)
			}
		})
	}
}

func statusFixture(revision, sequence int64, when time.Time) *store.StatusObservation {
	return &store.StatusObservation{
		OperationID: "ior-report-" + strconv.FormatInt(sequence, 10), RequestID: "request", Generation: 3, Revision: revision, Sequence: sequence,
		ObservedAt: when, ReceivedAt: when.Add(30 * time.Second),
		View: json.RawMessage(`{"lastObservation":{"components":[{"componentId":"web","verifiedEndpoint":"https://example.test/"}]}}`),
	}
}
