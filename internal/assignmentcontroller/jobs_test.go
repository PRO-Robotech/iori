//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAssignmentControllerStartsPinnedJobsOnlyAfterFullOpen(t *testing.T) {
	f := newFixture(t)
	jobs := attachOpenJobs(t, f)
	workerOwner := &f.enrollment.Owners[2]
	workerOwner.OrdinaryWorkloadComponentID = "worker"
	ordinary := &ordinaryOwnerTransport{scope: workerOwner.Scope, digest: testWorkloadDigest("c"), commands: make(map[string]string)}
	workerOwner.Transport = ordinaryOwnerTransportFunc(func(ctx context.Context, raw []byte) ([]byte, int, error) {
		payload, err := ownercontrol.Unwrap(raw, workerOwner.Scope)
		if err != nil {
			return nil, 0, err
		}
		var request ownerRequest
		if err := json.Unmarshal(payload, &request); err != nil {
			return nil, 0, err
		}
		switch request.Action {
		case "preview", "execute":
			return ordinary.PostStatus(ctx, raw)
		default:
			return f.owners[2].PostStatus(ctx, raw)
		}
	})
	f.enrollment.ActiveRevision = func(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) error {
		return f.journal.ReconcileOrdinaryWorkloads(ctx, target, enrollment)
	}
	f.restart()
	worker := &ioriv1.ComponentSpec{ComponentId: "worker", Kind: "worker", Image: "registry.example/worker@" + testWorkloadDigest("d"), Replicas: proto.Int32(1)}
	job := setJobDeclaration(t, f.live, "Run.v1", worker)
	jobs.loseStartReply = true
	f.owners[1].loseOpen = true
	f.poll(errTransportLost)
	if len(jobs.requests) != 0 || len(ordinary.requests) != 0 {
		t.Fatalf("effects ran before every gate opened: jobs = %+v, ordinary calls = %+v", jobs.requests, ordinary.requests)
	}

	f.restart()
	f.poll(errTransportLost)
	if len(jobs.requests) != 1 || len(jobs.runs) != 1 || len(ordinary.requests) != 2 || ordinary.dispatches != 1 {
		t.Fatalf("lost Start did not preserve the ordinary path: jobs = %+v, runs = %+v, ordinary calls = %+v", jobs.requests, jobs.runs, ordinary.requests)
	}
	start := jobs.requests[0]
	if start.Action != "start" || start.ComponentID != "migrate" || start.RunKey != "Run.v1" ||
		start.DefinitionDigest != job || start.Open != nil || start.Pair.Revision != 2 {
		t.Fatalf("Start escaped the current Job declaration: %+v", start)
	}

	f.restart()
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("unexpected event after retry: %+v", event) })
	if len(jobs.requests) != 3 || !reflect.DeepEqual(jobs.requests[1], start) || len(jobs.runs) != 1 ||
		len(ordinary.requests) != 3 || ordinary.dispatches != 1 || len(f.reports) != 1 {
		t.Fatalf("restart changed a Job key or replayed the activation: jobs = %+v, runs = %+v, ordinary calls = %+v", jobs.requests, jobs.runs, ordinary.requests)
	}
	settle := jobs.requests[2]
	if settle.Action != "settle" || settle.Open == nil || !*settle.Open || *settle.Pair != *start.Pair ||
		settle.ComponentID != start.ComponentID || settle.RunKey != start.RunKey || settle.DefinitionDigest != "" {
		t.Fatalf("Settle did not ask for the exact open run: %+v", settle)
	}

	f.owners[1].open = false
	f.pollGateConflict("test-routes read-open: HTTP 409")
	if len(jobs.requests) != 3 || len(ordinary.requests) != 3 {
		t.Fatal("effects continued after a required gate stopped confirming open")
	}
}

func TestOpenJobReplayPreservesSourceAcrossRevisionsAndPromotion(t *testing.T) {
	f := newFixture(t)
	jobs := attachOpenJobs(t, f)
	const runKey = "Run.v1"
	oldDefinition := setJobDeclaration(t, f.live, runKey)
	f.live.Target.Mode = activeMode
	confirmed := func(wantGeneration, wantRevision, sourceGeneration, sourceRevision int64, wantKey, wantDefinition string) JobOutcome {
		t.Helper()
		jobs.owner.open = true
		jobs.owner.pair = pair{Generation: wantGeneration, Revision: wantRevision, Digest: f.live.GetProtectedTargetsDigest()}
		outcomes, err := reconcileJobs(t.Context(), f.live, f.enrollment)
		if err != nil || len(outcomes) != 1 {
			t.Fatalf("confirmed outcomes = %+v, error = %v", outcomes, err)
		}
		got := outcomes[0]
		if got.Scope != jobs.owner.scope || got.AssignmentGeneration != wantGeneration || got.SpecRevision != wantRevision ||
			got.ProtectedTargetsDigest != f.live.GetProtectedTargetsDigest() || got.ComponentID != "migrate" ||
			got.RunKey != wantKey || got.RunDefinitionDigest != wantDefinition || got.SourceGeneration != sourceGeneration ||
			got.SourceRevision != sourceRevision || got.State != "succeeded" || got.ExecutionEvidenceRef == "" ||
			got.ImageDigest != testWorkloadDigest("a") || got.RuntimeImageDigest != testWorkloadDigest("b") || got.CompletedAt.IsZero() {
			t.Fatalf("outcome lost selected or source identity: %+v", got)
		}
		return got
	}
	first := confirmed(1, 2, 1, 2, runKey, oldDefinition)
	f.setTarget(activeMode, 1, 3)
	setJobDeclaration(t, f.live, runKey)
	confirmed(1, 3, 1, 2, runKey, oldDefinition)
	f.setTarget(activeMode, 2, 3)
	setJobDeclaration(t, f.live, runKey)
	inherited := confirmed(2, 3, 1, 2, runKey, oldDefinition)
	if len(jobs.runs) != 1 || inherited.ExecutionEvidenceRef != first.ExecutionEvidenceRef || inherited.CompletedAt != first.CompletedAt {
		t.Fatalf("promotion re-created the inherited run: %+v", jobs.runs)
	}
	f.setTarget(activeMode, 2, 4)
	newDefinition := setJobDeclaration(t, f.live, "Run.v2")
	if newDefinition == oldDefinition {
		t.Fatal("runKey failed to change the definition fingerprint")
	}
	changed := confirmed(2, 4, 2, 4, "Run.v2", newDefinition)
	if len(jobs.runs) != 2 || changed.ExecutionEvidenceRef == first.ExecutionEvidenceRef {
		t.Fatalf("new declaration did not use its distinct run key: %+v", jobs.runs)
	}
}

func TestOpenJobsRejectScopeAndUnconfirmedOutcomes(t *testing.T) {
	tests := []struct {
		name      string
		change    func(*fixture, *openJobTransport)
		wantErr   error
		wantCalls int
	}{
		{"barrier-only owner", func(f *fixture, _ *openJobTransport) { f.enrollment.Owners[0].JobComponentID = "" }, nil, 0},
		{"wrong owner kind", func(f *fixture, _ *openJobTransport) { f.enrollment.Owners[2].JobComponentID = "migrate" }, errJobCapability, 0},
		{"wrong scope", func(f *fixture, _ *openJobTransport) { f.enrollment.Owners[0].Address.ProjectID = "another" }, errTargetChanged, 0},
		{"wrong snapshot revision", func(f *fixture, _ *openJobTransport) { f.live.Current.Revision++ }, errTargetChanged, 0},
		{"wrong snapshot fingerprint", func(f *fixture, _ *openJobTransport) {
			f.live.Current.ComponentFingerprints[0].Fingerprint = testWorkloadDigest("b")
		}, errTargetChanged, 0},
		{"wrong response target", func(_ *fixture, o *openJobTransport) { o.replyScope.Target.TargetID = "other-jobs" }, ownercontrol.ErrScope, 1},
		{"wrong response run", func(_ *fixture, o *openJobTransport) { o.entryRunKey = "Other.run" }, errOwnerResponse, 1},
		{"fenced slot", func(_ *fixture, o *openJobTransport) { o.entryState = "fenced" }, errJobUnconfirmed, 1},
		{"start conflict", func(_ *fixture, o *openJobTransport) { o.startStatus = http.StatusConflict }, errJobUnconfirmed, 1},
		{"settle conflict", func(_ *fixture, o *openJobTransport) { o.settleStatus = http.StatusConflict }, errJobUnconfirmed, 2},
		{"native confirmation unavailable", func(_ *fixture, o *openJobTransport) { o.settleStatus = http.StatusServiceUnavailable }, errJobUnconfirmed, 2},
		{"wrong definition digest", func(_ *fixture, o *openJobTransport) {
			o.changeOutcome = func(outcome *jobOutcome) { outcome.RunDefinitionDigest = testWorkloadDigest("d") }
		}, errOwnerResponse, 2},
		{"wrong image digest", func(_ *fixture, o *openJobTransport) {
			o.changeOutcome = func(outcome *jobOutcome) { outcome.ImageDigest = testWorkloadDigest("d") }
		}, errOwnerResponse, 2},
		{"future source revision", func(_ *fixture, o *openJobTransport) {
			o.changeOutcome = func(outcome *jobOutcome) { outcome.SourceRevision++ }
		}, errOwnerResponse, 2},
		{"future source generation", func(_ *fixture, o *openJobTransport) {
			o.changeOutcome = func(outcome *jobOutcome) { outcome.SourceGeneration++ }
		}, errOwnerResponse, 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			jobs := attachOpenJobs(t, f)
			setJobDeclaration(t, f.live, "Run.v1")
			f.live.Target.Mode = activeMode
			jobs.owner.open = true
			jobs.owner.pair = pair{Generation: 1, Revision: 2, Digest: f.live.GetProtectedTargetsDigest()}
			test.change(f, jobs)
			outcomes, err := reconcileJobs(t.Context(), f.live, f.enrollment)
			if !errors.Is(err, test.wantErr) || len(outcomes) != 0 || len(jobs.requests) != test.wantCalls {
				t.Fatalf("outcomes = %+v, err = %v, calls = %+v", outcomes, err, jobs.requests)
			}
		})
	}
}

func TestAssignmentControllerRetriesUnconfirmedJobWithoutOrdinaryEnrollment(t *testing.T) {
	f := newFixture(t)
	jobs := attachOpenJobs(t, f)
	setJobDeclaration(t, f.live, "Run.v1")
	jobs.settleStatus = http.StatusConflict
	f.restart()
	f.poll(errJobUnconfirmed)
	if len(jobs.requests) != 2 || len(jobs.runs) != 1 || len(f.reports) != 1 {
		t.Fatalf("unexpected work while settlement is unconfirmed: %+v", jobs.requests)
	}

	jobs.settleStatus = 0
	jobs.changeOutcome = func(outcome *jobOutcome) { outcome.State = "failed" }
	f.restart()
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("unexpected failed-outcome transport event: %+v", event) })
	if len(jobs.requests) != 4 || !reflect.DeepEqual(jobs.requests[:2], jobs.requests[2:]) || len(jobs.runs) != 1 || len(f.reports) != 1 {
		t.Fatalf("unconfirmed owner outcome changed the retried command: %+v", jobs.requests)
	}
	outcomes, err := reconcileJobs(t.Context(), f.live, f.enrollment)
	if err != nil || len(outcomes) != 1 || outcomes[0].State != "failed" || outcomes[0].ExecutionEvidenceRef == "" {
		t.Fatalf("terminal failure outcome = %+v, error = %v", outcomes, err)
	}
}

func TestMigrationJobMayOnlySettleAfterPrepareFails(t *testing.T) {
	prepareErr := errors.New("migration approval is no longer valid")
	for _, tc := range []struct {
		name        string
		migration   bool
		started     bool
		change      func(*jobOutcome)
		wantOutcome bool
		wantSettle  bool
	}{
		{name: "exact terminal migration", migration: true, started: true, wantOutcome: true, wantSettle: true},
		{name: "no migration was started", migration: true, wantSettle: true},
		{name: "foreign definition", migration: true, started: true, wantSettle: true,
			change: func(outcome *jobOutcome) { outcome.RunDefinitionDigest = testWorkloadDigest("f") }},
		{name: "foreign image", migration: true, started: true, wantSettle: true,
			change: func(outcome *jobOutcome) { outcome.ImageDigest = testWorkloadDigest("f") }},
		{name: "missing execution evidence", migration: true, started: true, wantSettle: true,
			change: func(outcome *jobOutcome) { outcome.ExecutionEvidenceRef = "" }},
		{name: "ordinary Job", started: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			jobs := attachOpenJobs(t, f)
			const runKey = "Run.current"
			component := &ioriv1.ComponentSpec{ComponentId: "migrate", Kind: "job",
				Image: "registry.example/migrate@" + testWorkloadDigest("a"), RunKey: proto.String(runKey)}
			if tc.migration {
				component.DatabaseMigration = &ioriv1.JobDatabaseMigration{EnvironmentId: "ien-0123456789abcdefh", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567"}
			}
			definition := setOpenJobSnapshot(t, f.live, &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{component}})["migrate"]
			f.live.Target.Mode = activeMode
			jobs.owner.open = true
			jobs.owner.pair = pair{Generation: 1, Revision: 2, Digest: f.live.GetProtectedTargetsDigest()}
			if tc.started {
				if outcomes, err := reconcileJobs(t.Context(), f.live, f.enrollment); err != nil || len(outcomes) != 1 {
					t.Fatalf("fixture Job was not started: %v", err)
				}
			} else {
				jobs.settleStatus = http.StatusConflict
			}
			jobs.requests, jobs.changeOutcome = nil, tc.change
			prepares := 0
			f.enrollment.Owners[0].PrepareJobPlan = func(context.Context, *ioriv1.ControllerTarget) error {
				prepares++
				return prepareErr
			}
			outcomes, err := reconcileJobs(t.Context(), f.live, f.enrollment)
			if tc.wantOutcome {
				if err != nil || len(outcomes) != 1 || outcomes[0].RunKey != runKey || outcomes[0].RunDefinitionDigest != definition {
					t.Fatalf("the already-started migration did not report its exact outcome: %v", err)
				}
			} else if len(outcomes) != 0 || !errors.Is(err, prepareErr) {
				t.Fatalf("unconfirmed migration outcome escaped Prepare failure: %v", err)
			}
			if prepares != 1 {
				t.Fatalf("Prepare was retried within settlement: %d calls", prepares)
			}
			if tc.wantSettle {
				if len(jobs.requests) != 1 || jobs.requests[0].Action != "settle" || jobs.requests[0].RunKey != runKey ||
					jobs.requests[0].Open == nil || !*jobs.requests[0].Open {
					t.Fatalf("only exact open-run Settle is allowed: %+v", jobs.requests)
				}
			} else if len(jobs.requests) != 0 {
				t.Fatalf("ordinary Job sent an owner request after Prepare failed: %+v", jobs.requests)
			}
		})
	}
}

func TestAssignmentControllerRejectsDuplicateJobEnrollment(t *testing.T) {
	f := newFixture(t)
	attachOpenJobs(t, f)
	other := f.enrollment.Owners[0]
	other.Target = store.FenceTarget{Kind: "jobs", TargetID: "second-jobs-owner"}
	f.enrollment.Owners = append(f.enrollment.Owners, other)
	if _, err := New(f, f, f.journal, f.verifier, []Enrollment{f.enrollment}); !errors.Is(err, errJobCapability) {
		t.Fatalf("duplicate Job pin error = %v", err)
	}
}

func (f *fixture) pollGateConflict(want string) {
	f.t.Helper()
	var events []Event
	f.controller.Poll(f.t.Context(), func(event Event) { events = append(events, event) })
	if len(events) != 1 || events[0].Err == nil || events[0].Err.Error() != want {
		f.t.Fatalf("events = %+v, wanted gate conflict %q", events, want)
	}
}

func setJobDeclaration(t *testing.T, target *ioriv1.ControllerTarget, runKey string, neighbors ...*ioriv1.ComponentSpec) string {
	t.Helper()
	component := &ioriv1.ComponentSpec{ComponentId: "migrate", Kind: "job", Image: "registry.example/migrate@" + testWorkloadDigest("a"), RunKey: proto.String(runKey)}
	unmanaged := proto.CloneOf(component)
	unmanaged.ComponentId = "unmanaged-job"
	input := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: append([]*ioriv1.ComponentSpec{component, unmanaged}, neighbors...)}
	return setOpenJobSnapshot(t, target, input)[component.GetComponentId()]
}

func setOpenJobSnapshot(t *testing.T, target *ioriv1.ControllerTarget, input *ioriv1.ApplicationSpec) map[string]string {
	t.Helper()
	normalized, err := spec.NormalizeV1(input, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	current := target.GetCurrent()
	current.Spec, current.SpecDigest, current.NormalizationVersion = normalized.Spec, normalized.Digest, spec.Version3
	current.ComponentFingerprints = nil
	for _, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		current.ComponentFingerprints = append(current.ComponentFingerprints, &ioriv1.ComponentFingerprint{
			ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id],
		})
	}
	return normalized.ComponentFingerprints
}

type openJobTransport struct {
	t              *testing.T
	owner          *fakeOwner
	replyScope     ownercontrol.Scope
	requests       []ownerRequest
	runs           map[string]jobOutcome
	loseStartReply bool
	entryState     string
	entryRunKey    string
	startStatus    int
	settleStatus   int
	changeOutcome  func(*jobOutcome)
}

func attachOpenJobs(t *testing.T, f *fixture) *openJobTransport {
	t.Helper()
	owner := &f.enrollment.Owners[0]
	transport := &openJobTransport{t: t, owner: f.owners[0], replyScope: owner.Scope,
		runs: make(map[string]jobOutcome), entryState: "created"}
	owner.JobComponentID, owner.Transport = "migrate", transport
	return transport
}

func (o *openJobTransport) PostStatus(ctx context.Context, raw []byte) ([]byte, int, error) {
	o.t.Helper()
	payload, err := ownercontrol.Unwrap(raw, o.owner.scope)
	if err != nil {
		o.t.Fatal(err)
	}
	var request ownerRequest
	if err := json.Unmarshal(payload, &request); err != nil {
		o.t.Fatal(err)
	}
	if request.Action != "start" && (request.Action != "settle" || request.Open == nil || !*request.Open) {
		return o.owner.PostStatus(ctx, raw)
	}
	o.requests = append(o.requests, request)
	if !o.owner.open || request.Pair == nil || *request.Pair != o.owner.pair || request.ComponentID != "migrate" {
		o.t.Fatalf("request escaped the exact open Job gate: %+v", request)
	}
	field := "entry"
	key := request.RunKey
	var value any
	switch request.Action {
	case "start":
		if o.startStatus != 0 {
			return nil, o.startStatus, nil
		}
		if _, exists := o.runs[key]; !exists && o.entryState == "created" {
			o.runs[key] = jobOutcome{ComponentID: request.ComponentID, RunKey: key, RunDefinitionDigest: request.DefinitionDigest,
				SourceGeneration: request.Pair.Generation, SourceRevision: request.Pair.Revision, State: "succeeded",
				ExecutionEvidenceRef: "evidence-" + key, ImageDigest: testWorkloadDigest("a"), RuntimeImageDigest: testWorkloadDigest("b"),
				CompletedAt: time.Now().Add(-time.Second).UTC().Format(ownerTimeLayout)}
		}
		if o.loseStartReply {
			o.loseStartReply = false
			return nil, 0, errTransportLost
		}
		if o.entryRunKey != "" {
			key = o.entryRunKey
		}
		value = jobEntry{ComponentID: request.ComponentID, RunKey: key, State: o.entryState}
	case "settle":
		if o.settleStatus != 0 {
			return nil, o.settleStatus, nil
		}
		outcome, exists := o.runs[key]
		if !exists {
			o.t.Fatalf("settled unknown run %q", key)
		}
		if o.changeOutcome != nil {
			o.changeOutcome(&outcome)
		}
		field, value = "outcome", outcome
	}
	result, err := ownercontrol.Wrap(o.replyScope, map[string]any{"version": 1, "action": request.Action, field: value})
	return result, http.StatusOK, err
}
