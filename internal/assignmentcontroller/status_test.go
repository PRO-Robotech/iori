//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func statusClockAt(at time.Time) func() time.Time {
	return func() time.Time { return at }
}

func TestEnvironmentStatusJournalDoesNotBlockIndependentReportOnUnknownOutcome(t *testing.T) {
	first, second := newFixture(t), newFixture(t)
	second.enrollment.Address.EnvironmentID = "ien-00000000000000002"
	for i := range second.enrollment.Owners {
		second.enrollment.Owners[i].Address = second.enrollment.Address
	}
	a := prepareStatusFixture(t, first, 1, 2)
	b := prepareStatusFixture(t, second, 1, 2)
	stored, err := second.journal.loadStatus(second.enrollment)
	if err != nil || stored == nil {
		t.Fatalf("fixture has no second status journal: %v", err)
	}
	if err := first.journal.saveStatus(second.enrollment, stored); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		at := time.Now().UTC()
		inFlight := make(chan struct{})
		acknowledge := make(chan struct{})
		firstResult := make(chan error, 1)
		go func() {
			_, _, err := first.journal.reportStatus(t.Context(),
				statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
					close(inFlight)
					<-acknowledge
					return nil, errTransportLost
				}), first.enrollment, a, statusSample(a, at), statusClockAt(at))
			firstResult <- err
		}()
		<-inFlight
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		receipt, _, err := first.journal.reportStatus(ctx,
			statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
				return statusReply(t, second, request, at, store.ResultAccepted, nil), nil
			}), second.enrollment, b, statusSample(b, at), statusClockAt(at))
		close(acknowledge)
		firstErr := <-firstResult
		if err != nil || receipt.GetSequence() != 1 || !errors.Is(firstErr, errTransportLost) {
			t.Fatalf("independent status report got %v, first returned %v", err, firstErr)
		}
		pending, err := first.journal.loadStatus(first.enrollment)
		if err != nil || pending == nil || pending.Pending == nil || pending.Sequence != 0 {
			t.Fatalf("independent status changed the pending report: %v", err)
		}
	})
}

func TestStatusJournalReceiptCrossingFreshnessDeadline(t *testing.T) {
	for _, elapsed := range []time.Duration{statusevidence.Freshness - time.Millisecond, statusevidence.Freshness} {
		t.Run(elapsed.String(), func(t *testing.T) {
			f := newFixture(t)
			active := prepareStatusFixture(t, f, 1, 2)
			observed := time.Now().UTC().Truncate(time.Millisecond)
			now := observed
			signals := 0
			f.enrollment.observeReady = func(pair, time.Time) { signals++ }
			reporter := statusReportFunc(func(_ context.Context, req *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
				now = observed.Add(elapsed)
				// A prompt commit still has a stale receipt if its delivery is delayed.
				return statusReply(t, f, req, observed, store.ResultAccepted, nil), nil
			})
			receipt, progress, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active,
				statusSample(active, observed), func() time.Time { return now })
			if err != nil || receipt.GetSequence() != 1 {
				t.Fatalf("unconfirmed original report: %v, %v", receipt, err)
			}
			want, wantSignals := statusSent, 1
			if elapsed >= statusevidence.Freshness {
				want, wantSignals = statusResample, 0
			}
			if progress != want || signals != wantSignals {
				t.Fatalf("progress=%v signals=%d, want %v and %d", progress, signals, want, wantSignals)
			}
		})
	}
}

func TestSuspensionReceiptSignalsConvergenceWithoutReady(t *testing.T) {
	f := newFixture(t)
	active := prepareStatusFixture(t, f, 1, 2)
	at := time.Now().UTC().Truncate(time.Millisecond)
	candidate := statusSample(active, at)
	candidate.Components[0].State, candidate.Components[0].ReadyInstances = "suspended", nil
	f.enrollment.observeReady = func(pair, time.Time) { t.Error("suspension signaled readiness") }
	confirmed := false
	f.enrollment.observeSuspended = func(p pair, observed time.Time) {
		confirmed = p == active.pair && observed.Equal(at)
	}
	reporter := statusReportFunc(func(_ context.Context, req *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
		if confirmed {
			t.Error("convergence was signaled before receipt validation")
		}
		return statusReply(t, f, req, at, store.ResultAccepted, nil), nil
	})
	receipt, progress, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, candidate, statusClockAt(at))
	if err != nil || receipt == nil || progress != statusSent || !confirmed {
		t.Fatalf("suspension got receipt %v, progress %v, confirmed %t, error %v", receipt, progress, confirmed, err)
	}
}

func TestStatusJournalReplaysExactReportAfterRestart(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	active := prepareStatusFixture(t, f, 1, 2)
	candidate := statusSample(active, now)
	var originalBody []byte
	var originalKey string
	var reply *operation.Operation
	calls := 0
	reporter := statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
		calls++
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if calls == 1 {
			saved, err := f.journal.loadStatus(f.enrollment)
			if err != nil || saved == nil || saved.Pending == nil || !bytes.Equal(body, saved.Pending.Body) || key != saved.Pending.Key {
				t.Fatalf("RPC preceded durable exact intent: %v", err)
			}
			originalBody, originalKey = body, key
			reply = statusReply(t, f, request, now, store.ResultAccepted, nil)
			return nil, errTransportLost
		}
		if calls != 2 || !bytes.Equal(body, originalBody) || key != originalKey {
			t.Fatal("retry did not use the original frozen report and request key")
		}
		return reply, nil
	})
	if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, candidate, statusClockAt(now)); receipt != nil || !errors.Is(err, errTransportLost) {
		t.Fatalf("unknown RPC returned receipt %v or wrong error %v", receipt, err)
	}
	f.restart()
	later := now.Add(2 * statusevidence.Freshness)
	replacement := statusSample(active, later)
	replacement.Components[0].State = "pending"
	f.enrollment.observeReady = func(pair, time.Time) { t.Fatal("stale recovered report signaled fresh readiness") }
	if receipt, progress, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, replacement, statusClockAt(later)); err != nil ||
		progress != statusResample || receipt.GetSequence() != 1 || receipt.GetResult() != store.ResultAccepted {
		t.Fatalf("expired sample did not recover original receipt: %v %v", receipt, err)
	}
	if calls != 2 {
		t.Fatalf("unexpected RPC count %d", calls)
	}
}

func TestRoutedStatusReplaysFrozenReportBeforeAnotherObservation(t *testing.T) {
	f := newRoutedStatusFixture(t, 3, 2, nil)
	f.enrollment.RoutedStatus = &f.profile
	at := f.query.ObservedAt
	var first *ioriv1.ReportStatusRequest
	var firstKey string
	calls := 0
	f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
		calls++
		if calls == 1 {
			report := request.GetReport()
			rows := report.GetComponents()
			if !report.GetObservedAt().AsTime().Equal(at) || len(rows) != 1 || rows[0].GetState() != "ready" ||
				len(rows[0].GetReadyInstances()) != 3 || len(rows[0].GetRoute().GetActiveDestinations()) != 2 {
				t.Fatalf("incomplete routed report: %v", report)
			}
			first, firstKey = proto.CloneOf(request), key
			return nil, errTransportLost
		}
		if calls != 2 || key != firstKey || !proto.Equal(request, first) {
			t.Fatalf("routed retry replaced the original report or key")
		}
		return statusReply(t, f.fixture, request, at.Add(time.Millisecond), store.ResultAccepted, nil), nil
	})
	f.restart()
	active, err := f.controller.readTarget(t.Context(), f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	pending := active
	pending.mode = pendingMode
	pending.target = proto.CloneOf(active.target)
	pending.target.Target.Mode = pendingMode
	if err := f.journal.prepareStatusGeneration(t.Context(), f.enrollment, pending); err != nil {
		t.Fatal(err)
	}
	if err := f.controller.reportObservations(t.Context(), f.enrollment, active, nil); !errors.Is(err, errTransportLost) {
		t.Fatalf("first report = %v", err)
	}
	// A newly captured claim would now fail before readback. Recovery must
	// use the saved report even when the live observer cannot produce a claim.
	f.observed.Workload.SnapshotID = ""
	f.restart()
	if err := f.controller.reportObservations(t.Context(), f.enrollment, active, nil); err != nil || calls != 2 {
		t.Fatalf("pending report was not recovered before capture: calls=%d err=%v", calls, err)
	}
}

func TestRoutedStatusReportsAcceptingSuccessorAndExactJobOutcome(t *testing.T) {
	f := newRoutedStatusFixtureSlot(t, 3, 3, true, nil)
	attachOpenJobs(t, f.fixture)
	const runKey = "Run.v1"
	web := proto.CloneOf(f.live.GetCurrent().GetSpec().GetComponents()[0])
	definition := setJobDeclaration(t, f.live, runKey, web)
	f.enrollment.RoutedStatus = &f.profile
	at := f.query.ObservedAt
	calls := 0
	f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
		calls++
		report := request.GetReport()
		web := routedReportComponent(t, report, f.query.ComponentID)
		job := routedReportComponent(t, report, "migrate")
		if !report.GetObservedAt().AsTime().Equal(at) || web.GetState() != "ready" || len(web.GetReadyInstances()) != 3 ||
			len(web.GetRoute().GetActiveDestinations()) != 3 || report.GetAssignmentGeneration() != f.query.Scope.AssignmentGeneration ||
			report.GetSpecRevision() != f.query.Scope.SpecRevision || job.GetState() != "succeeded" || job.GetRunKey() != runKey ||
			job.GetRunDefinitionDigest() != definition || job.GetExecutionEvidenceRef() != "confirmed-job" {
			t.Fatalf("incomplete successor report: %v", report)
		}
		return statusReply(t, f.fixture, request, at.Add(time.Millisecond), store.ResultAccepted, nil), nil
	})
	f.restart()
	active, err := f.controller.readTarget(t.Context(), f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	pending := active
	pending.mode = pendingMode
	pending.target = proto.CloneOf(active.target)
	pending.target.Target.Mode = pendingMode
	if err := f.journal.prepareStatusGeneration(t.Context(), f.enrollment, pending); err != nil {
		t.Fatal(err)
	}
	outcome := JobOutcome{Scope: f.enrollment.Owners[0].Scope, AssignmentGeneration: active.pair.Generation,
		SpecRevision: active.pair.Revision, ProtectedTargetsDigest: active.pair.Digest,
		ComponentID: "migrate", RunKey: runKey, RunDefinitionDigest: definition, State: "succeeded",
		ExecutionEvidenceRef: "confirmed-job", ImageDigest: testWorkloadDigest("a"), RuntimeImageDigest: testWorkloadDigest("b"),
		CompletedAt: at.Add(-time.Millisecond)}
	err = f.controller.reportObservations(t.Context(), f.enrollment, active, []JobOutcome{outcome})
	if err != nil || calls != 1 || f.routeReads != 2 || f.snapshotReads != 1 {
		t.Fatalf("successor report calls = %d, route reads = %d, snapshot reads = %d, error = %v", calls, f.routeReads, f.snapshotReads, err)
	}
}

func routedReportComponent(t *testing.T, report *ioriv1.StatusReport, id string) *ioriv1.ComponentObservation {
	t.Helper()
	for _, component := range report.GetComponents() {
		if component.GetComponentId() == id {
			return component
		}
	}
	t.Fatalf("report did not include component %s", id)
	return nil
}

func TestRoutedStatusReportsConfirmedFailedJobWhenHTTPSIsUnavailable(t *testing.T) {
	f := newRoutedStatusFixture(t, 3, 2, nil)
	attachOpenJobs(t, f.fixture)
	const runKey = "Run.v1"
	web := proto.CloneOf(f.live.GetCurrent().GetSpec().GetComponents()[0])
	definition := setJobDeclaration(t, f.live, runKey, web)
	f.enrollment.RoutedStatus = &f.profile
	f.observed.Workload.SnapshotID = ""
	calls := 0
	f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
		calls++
		rows := request.GetReport().GetComponents()
		if len(rows) != 3 {
			t.Fatalf("failure did not carry the full declaration: %v", rows)
		}
		for _, row := range rows {
			if row.GetComponentId() == "migrate" {
				if row.GetState() != "failed" || row.GetRunKey() != runKey ||
					row.GetRunDefinitionDigest() != definition || row.GetExecutionEvidenceRef() != "evidence-failed" {
					t.Fatalf("confirmed Job failure was replaced: %v", row)
				}
			} else if row.GetState() != "pending" || len(row.GetReadyInstances()) != 0 || row.GetRoute() != nil {
				t.Fatalf("report invented evidence for another component: %v", row)
			}
		}
		return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
	})
	f.restart()
	active, err := f.controller.readTarget(t.Context(), f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	pending := active
	pending.mode = pendingMode
	pending.target = proto.CloneOf(active.target)
	pending.target.Target.Mode = pendingMode
	if err := f.journal.prepareStatusGeneration(t.Context(), f.enrollment, pending); err != nil {
		t.Fatal(err)
	}
	outcome := JobOutcome{Scope: f.enrollment.Owners[0].Scope, AssignmentGeneration: active.pair.Generation,
		SpecRevision: active.pair.Revision, ProtectedTargetsDigest: active.pair.Digest,
		ComponentID: "migrate", RunKey: runKey, RunDefinitionDigest: definition, State: "failed",
		ExecutionEvidenceRef: "evidence-failed", ImageDigest: testWorkloadDigest("a"), RuntimeImageDigest: testWorkloadDigest("b"),
		CompletedAt: time.Now().UTC().Truncate(time.Millisecond).Add(-time.Second)}
	err = f.controller.reportObservations(t.Context(), f.enrollment, active, []JobOutcome{outcome})
	if !errors.Is(err, errRoutedStatusEvidence) || calls != 1 {
		t.Fatalf("unavailable HTTPS hid a Job failure: calls=%d err=%v", calls, err)
	}
}

func TestStatusJournalUsesGenerationCursorAcrossRevisions(t *testing.T) {
	for _, result := range []string{store.ResultAccepted, store.ResultAcceptedHistory} {
		t.Run(result, func(t *testing.T) {
			f := newFixture(t)
			now := time.Now().UTC().Truncate(time.Millisecond)
			rev2 := prepareStatusFixture(t, f, 1, 2)
			calls := 0
			reporter := statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
				calls++
				report := request.GetReport()
				switch calls {
				case 1:
					return nil, errTransportLost
				case 2:
					if report.GetSpecRevision() != 2 || report.GetSequence() != 1 {
						t.Fatal("new revision replaced unresolved older report")
					}
					return statusReply(t, f, request, now, result, nil), nil
				case 3:
					if report.GetAssignmentGeneration() != 1 || report.GetSpecRevision() != 3 || report.GetSequence() != 2 ||
						!report.GetObservedAt().AsTime().Equal(now.Add(time.Millisecond)) {
						t.Fatalf("new revision did not use the same generation high-water: %v", report)
					}
					return nil, errTransportLost
				case 4:
					if report.GetAssignmentGeneration() != 2 || report.GetSpecRevision() != 3 || report.GetSequence() != 1 {
						t.Fatalf("fresh generation reused retired frozen report or counter: %v", report)
					}
				default:
					t.Fatalf("unexpected RPC %d", calls)
				}
				return statusReply(t, f, request, now, store.ResultAccepted, nil), nil
			})
			if _, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, rev2, statusSample(rev2, now), statusClockAt(now)); !errors.Is(err, errTransportLost) {
				t.Fatal(err)
			}
			f.restart()
			rev3 := statusFixtureSnapshot(t, f, activeMode, 1, 3)
			if receipt, progress, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, rev3, statusSample(rev3, now), statusClockAt(now)); err != nil || receipt != nil || progress != statusSent {
				t.Fatalf("history reached current caller: %v %v", receipt, err)
			}
			if _, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, rev3, statusSample(rev3, now), statusClockAt(now)); !errors.Is(err, errStatusCandidate) {
				t.Fatalf("same timestamp reused across revisions: %v", err)
			}
			if _, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, rev3, statusSample(rev3, now.Add(time.Millisecond)), statusClockAt(now)); !errors.Is(err, errTransportLost) {
				t.Fatal(err)
			}
			newActive := prepareStatusFixture(t, f, 2, 3)
			if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, newActive, statusSample(newActive, now), statusClockAt(now)); err != nil || receipt.GetSequence() != 1 {
				t.Fatalf("new generation could not start: %v %v", receipt, err)
			}
		})
	}
}

func TestStatusJournalRejectsMismatchedScopeAndMissingHighWater(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	active := statusFixtureSnapshot(t, f, activeMode, 1, 2)
	forbidden := statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
		t.Fatal("unfenced report reached Iori")
		return nil, nil
	})
	if _, _, err := f.journal.reportStatus(t.Context(), forbidden, f.enrollment, active, statusSample(active, now), statusClockAt(now)); !errors.Is(err, errStatusRecovery) {
		t.Fatalf("active without initialization: %v", err)
	}
	if err := f.journal.prepareStatusGeneration(t.Context(), f.enrollment, active); !errors.Is(err, errTargetChanged) {
		t.Fatalf("active target initialized status state: %v", err)
	}
	active = prepareStatusFixture(t, f, 1, 2)
	other := f.enrollment
	other.Address.ProjectID = "different"
	if _, _, err := f.journal.reportStatus(t.Context(), forbidden, other, active, statusSample(active, now), statusClockAt(now)); !errors.Is(err, errTargetChanged) {
		t.Fatalf("report reached a different enrolled environment: %v", err)
	}
	other = f.enrollment
	other.Binding = testWorkloadDigest("f")
	if _, _, err := f.journal.reportStatus(t.Context(), forbidden, other, active, statusSample(active, now), statusClockAt(now)); !errors.Is(err, errStatusRecovery) {
		t.Fatalf("different endpoint binding loaded the status journal: %v", err)
	}
	for _, mutate := range []func(*ioriv1.StatusReport){
		func(r *ioriv1.StatusReport) { r.AssignmentGeneration++ },
		func(r *ioriv1.StatusReport) { r.SpecRevision++ },
		func(r *ioriv1.StatusReport) { r.Sequence = 12 },
		func(r *ioriv1.StatusReport) { r.Components[0].ComponentId = "other" },
		func(r *ioriv1.StatusReport) { r.Components[0].Kind = "job" },
		func(r *ioriv1.StatusReport) { r.Components[0].ReadyInstances = nil },
		func(r *ioriv1.StatusReport) { r.ObservedAt = timestamppb.New(now.Add(-statusevidence.Freshness)) },
	} {
		candidate := statusSample(active, now)
		mutate(candidate)
		if _, _, err := f.journal.reportStatus(t.Context(), forbidden, f.enrollment, active, candidate, statusClockAt(now)); !errors.Is(err, errStatusCandidate) {
			t.Fatalf("different sample reached the reporter: %v", err)
		}
	}
	if err := os.Remove(f.journal.statusPath(f.enrollment)); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if _, _, err := f.journal.reportStatus(t.Context(), forbidden, f.enrollment, active, statusSample(active, now), statusClockAt(now)); !errors.Is(err, errStatusRecovery) {
		t.Fatalf("lost file restarted active high-water: %v", err)
	}
}

func TestStatusJournalDoesNotAdvanceOnForgedReceipt(t *testing.T) {
	cases := map[string]func(*operation.Operation, *ioriv1.StatusReceipt){
		"scope":     func(_ *operation.Operation, r *ioriv1.StatusReceipt) { r.Address.ProjectId = "different" },
		"principal": func(o *operation.Operation, _ *ioriv1.StatusReceipt) { o.PrincipalId = "different" },
		"done":      func(o *operation.Operation, _ *ioriv1.StatusReceipt) { o.Done = false },
		"revision":  func(_ *operation.Operation, r *ioriv1.StatusReceipt) { r.SpecRevision++ },
		"generation": func(_ *operation.Operation, r *ioriv1.StatusReceipt) {
			r.AssignmentGeneration++
		},
		"sequence": func(_ *operation.Operation, r *ioriv1.StatusReceipt) { r.Sequence++ },
		"result":   func(_ *operation.Operation, r *ioriv1.StatusReceipt) { r.Result = "ready" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			now := time.Now().UTC().Truncate(time.Millisecond)
			active := prepareStatusFixture(t, f, 1, 2)
			calls := 0
			var original string
			reporter := statusReportFunc(func(_ context.Context, req *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
				calls++
				switch calls {
				case 1:
					original = key
					return statusReply(t, f, req, now, store.ResultAccepted, mutate), nil
				case 2:
					if key != original || req.GetReport().GetSequence() != 1 {
						t.Fatal("journal advanced on a forged receipt")
					}
				default:
					t.Fatal("unexpected status RPC")
				}
				return statusReply(t, f, req, now, store.ResultAccepted, nil), nil
			})
			if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, statusSample(active, now), statusClockAt(now)); receipt != nil ||
				status.Code(err) != codes.DataLoss {
				t.Fatalf("forged receipt returned %v %v", receipt, err)
			}
			f.restart()
			if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, nil, statusClockAt(now)); err != nil || receipt.GetSequence() != 1 {
				t.Fatalf("exact valid receipt could not advance after forgery: %v %v", receipt, err)
			}
		})
	}
}

func TestStatusJournalResamplesWithHigherCoordinatesAfterEvidenceRefusal(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	active := prepareStatusFixture(t, f, 1, 2)
	invalid := apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/report/components/0", "INVALID_EVIDENCE", "test")
	calls := 0
	var rejectedKey, frozenKey string
	var frozen *ioriv1.ReportStatusRequest
	reporter := statusReportFunc(func(_ context.Context, req *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
		calls++
		report := req.GetReport()
		switch calls {
		case 1:
			if report.GetSequence() != 1 {
				t.Fatal("first report did not start the cursor")
			}
			rejectedKey = key
			return nil, invalid
		case 2:
			if key == rejectedKey || report.GetSequence() != 2 {
				t.Fatal("new candidate reused a rejected intention")
			}
			frozenKey = key
			frozen = proto.CloneOf(req)
			return nil, errTransportLost
		case 3:
			if key != frozenKey || !proto.Equal(frozen, req) {
				t.Fatal("recovery lost the unresolved key")
			}
			return nil, invalid
		case 4:
			if key == frozenKey || key == rejectedKey || report.GetSequence() != 3 ||
				!report.GetObservedAt().AsTime().After(frozen.GetReport().GetObservedAt().AsTime()) {
				t.Fatal("fresh report reused coordinates of a potentially committed attempt")
			}
			return statusReply(t, f, req, now, store.ResultAccepted, nil), nil
		default:
			t.Fatal("unexpected status RPC")
			return nil, nil
		}
	})
	for i, want := range []error{invalid, errTransportLost, invalid} {
		if i == 1 {
			now = now.Add(time.Millisecond)
		}
		if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, statusSample(active, now), statusClockAt(now)); receipt != nil || !errors.Is(err, want) {
			t.Fatalf("expected original failure %v, got %v %v", want, receipt, err)
		}
		f.restart()
	}
	if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, statusSample(active, now), statusClockAt(now)); receipt != nil || !errors.Is(err, errStatusCandidate) {
		t.Fatalf("refused observation time was reused: %v %v", receipt, err)
	}
	now = now.Add(time.Millisecond)
	if receipt, _, err := f.journal.reportStatus(t.Context(), reporter, f.enrollment, active, statusSample(active, now), statusClockAt(now)); err != nil || receipt.GetSequence() != 3 {
		t.Fatalf("fresh sampling did not resume after evidence refusal: %v %v", receipt, err)
	}
}

func prepareStatusFixture(t *testing.T, f *fixture, generation, revision int64) snapshot {
	t.Helper()
	pending := statusFixtureSnapshot(t, f, pendingMode, generation, revision)
	if err := f.journal.prepareStatusGeneration(t.Context(), f.enrollment, pending); err != nil {
		t.Fatal(err)
	}
	return statusFixtureSnapshot(t, f, activeMode, generation, revision)
}

func statusFixtureSnapshot(t *testing.T, f *fixture, mode string, generation, revision int64) snapshot {
	t.Helper()
	f.setTarget(mode, generation, revision)
	f.live.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: "worker", Kind: "worker"},
	}}
	fresh, err := f.controller.readTarget(t.Context(), f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	return fresh
}

func statusSample(active snapshot, observedAt time.Time) *ioriv1.StatusReport {
	return &ioriv1.StatusReport{
		AssignmentGeneration: active.pair.Generation, SpecRevision: active.pair.Revision, ObservedAt: timestamppb.New(observedAt),
		Components: []*ioriv1.ComponentObservation{{ComponentId: "worker", Kind: "worker", State: "ready",
			ReadyInstances: []*ioriv1.InstanceEvidence{{InstanceId: "pod-1", Revision: active.pair.Revision,
				ImageDigest: testWorkloadDigest("a"), RuntimeImageDigest: testWorkloadDigest("b"), AppliedFingerprint: testWorkloadDigest("c")}}}},
	}
}

type statusReportFunc func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error)

func (f statusReportFunc) ReportStatus(ctx context.Context, request *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
	return f(ctx, request, key)
}

func statusReply(t *testing.T, f *fixture, request *ioriv1.ReportStatusRequest, now time.Time, result string,
	mutate func(*operation.Operation, *ioriv1.StatusReceipt)) *operation.Operation {
	t.Helper()
	address := f.live.GetTarget().GetAddress()
	report := request.GetReport()
	receipt := &ioriv1.StatusReceipt{Address: proto.CloneOf(address), CommittedAt: timestamppb.New(now),
		AssignmentGeneration: report.GetAssignmentGeneration(), SpecRevision: report.GetSpecRevision(),
		Sequence: report.GetSequence(), Result: result}
	controller := f.enrollment.Owners[0].ControllerID
	op := &operation.Operation{Id: ids.NewID("ior"), Done: true, PrincipalType: "service_account", PrincipalId: controller,
		CreatedBy: controller, CreatedAt: receipt.CommittedAt, ModifiedAt: receipt.CommittedAt}
	if mutate != nil {
		mutate(op, receipt)
	}
	reply, err := anypb.New(receipt)
	if err != nil {
		t.Fatal(err)
	}
	op.Result = &operation.Operation_Response{Response: reply}
	return op
}
