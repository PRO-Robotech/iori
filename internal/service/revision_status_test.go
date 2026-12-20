// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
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
	suspended := statusFixture(18, 5, observed)
	suspended.View = json.RawMessage(`{"lastObservation":{"components":[{"componentId":"web","kind":"web","state":"suspended","requestedReplicas":0,"matchingReadyReplicas":0}]}}`)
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
		{name: "fresh confirmed suspension", now: observed.Add(statusFreshness - time.Millisecond), last: suspended, state: "suspended", result: "suspended"},
		{name: "suspension at freshness deadline", now: observed.Add(statusFreshness), last: suspended, state: "stale", result: "wait"},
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

func TestRevisionStatusWithoutControllerReports(t *testing.T) {
	address := store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	activated := now.Add(-time.Second)
	target := &store.Snapshot{Revision: 18, CreatedAt: activated.Add(-time.Minute)}
	assigned := &store.AssignmentRecord{
		Generation: 3, ControllerSubjectID: "svc-0123456789abcdefg", RequestedAt: activated.Add(-time.Second),
		ActivatedAt: &activated, ActivatedBoundary: &activated,
	}
	ready := statusFixture(target.Revision, 2, now)
	ready.Complete = true
	request := &ioriv1.GetRevisionStatusRequest{EnvironmentId: address.EnvironmentID}
	ctx := WithAttempt(t.Context(), access.Actor{SubjectID: "user:reader", ClientID: "reader"}, "status-read", "", store.PublicAudience)

	fixture := &revisionStatusReadFixture{address: address}
	base := &Service{repo: fixture, authority: fixture, registration: fixture}
	svc, err := base.WithRevisionStatusReads(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if !svc.StatusEnabled() || svc.AssignmentsEnabled() || svc.Controller(fixture) != nil {
		t.Fatal("status reads require public access only")
	}
	controller := &Controller{service: svc}
	if _, err := controller.ReportStatus(t.Context(), &ioriv1.ReportStatusRequest{}); status.Code(err) != codes.NotFound {
		t.Fatalf("private status reporting returned %v, want NotFound", err)
	}

	fixture.state = store.RevisionStatusState{Assignment: store.AssignmentState{Address: address}}
	view, err := svc.GetRevisionStatus(ctx, request)
	if err != nil || view.GetState() != "spec_absent" {
		t.Fatalf("before first spec: status = %v, error = %v", view, err)
	}
	fixture.state.Assignment.Current, fixture.state.Target = target, target
	view, err = svc.GetRevisionStatus(ctx, request)
	if err != nil || view.GetState() != "unassigned" || view.GetRevision() != target.Revision {
		t.Fatalf("without an assignment: status = %v, error = %v", view, err)
	}

	fixture.state.Assignment.Latest, fixture.state.Assignment.Active = assigned, assigned
	fixture.state.Last, fixture.state.LastVerified = ready, ready
	view, err = svc.GetRevisionStatus(ctx, request)
	if err != nil || view.GetState() != "fence_plan_changed" || view.GetResult() != "wait" ||
		view.GetNextAction() != "contact_platform_operator" || view.GetFreshUntil() != nil ||
		view.GetCurrentAssignmentGeneration() != assigned.Generation {
		t.Fatalf("with a retained assignment: status = %v, error = %v", view, err)
	}
	for _, observation := range []*ioriv1.UserObservation{view.GetLastObservation(), view.GetLastVerified()} {
		if observation.GetReportOperationId() != ready.OperationID || len(observation.GetComponents()) != 1 ||
			observation.GetComponents()[0].GetVerifiedEndpoint() != "" {
			t.Fatalf("unexpected historical observation: %v", observation)
		}
	}

	fixture.state.Target = &store.Snapshot{Revision: 17}
	fixture.state.Last = nil
	request.Revision = proto.Int64(17)
	view, err = svc.GetRevisionStatus(ctx, request)
	if err != nil || view.GetState() != "superseded" || view.GetRevision() != 17 || view.GetDesiredRevision() != target.Revision {
		t.Fatalf("with a historical revision: status = %v, error = %v", view, err)
	}
}

type revisionStatusReadFixture struct {
	Repository
	access.Authority
	address store.Address
	state   store.RevisionStatusState
}

func (f *revisionStatusReadFixture) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	return store.Environment{Address: f.address, Confirmed: id == f.address.EnvironmentID}, nil
}

func (f *revisionStatusReadFixture) Confirmed(_ context.Context, address store.Address) (bool, error) {
	return address == f.address, nil
}

func (f *revisionStatusReadFixture) Check(_ context.Context, _ access.Actor, object, relation string) (bool, error) {
	return object == "iori_environment:"+f.address.EnvironmentID && relation == readRevisionStatus, nil
}

func (f *revisionStatusReadFixture) ReadRevisionStatus(_ context.Context, address store.Address, _ int64, _ time.Time) (store.RevisionStatusState, error) {
	if address != f.address {
		return store.RevisionStatusState{}, store.ErrNotFound
	}
	return f.state, nil
}

func statusFixture(revision, sequence int64, when time.Time) *store.StatusObservation {
	return &store.StatusObservation{
		OperationID: "ior-report-" + strconv.FormatInt(sequence, 10), RequestID: "request", Generation: 3, Revision: revision, Sequence: sequence,
		ObservedAt: when, ReceivedAt: when.Add(30 * time.Second),
		View: json.RawMessage(`{"lastObservation":{"components":[{"componentId":"web","verifiedEndpoint":"https://example.test/"}]}}`),
	}
}
