// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliwait

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const environmentID = "ien-00000000000000001"

var evaluatedAt = time.Date(2099, 2, 1, 1, 0, 0, 0, time.UTC)

type statusReaderFunc func(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error)

func (f statusReaderFunc) GetRevisionStatus(ctx context.Context, id string, revision *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
	return f(ctx, id, revision)
}

func TestWatchPinsCurrentRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		reads := statusReaderFunc(func(_ context.Context, id string, revision *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
			calls++
			if id != environmentID || (calls == 1 && revision != nil) || (calls > 1 && (revision == nil || *revision != 7)) {
				t.Fatalf("poll %d lost the target or its original revision", calls)
			}
			if calls == 1 {
				return statusSnapshot(7, 7, "reconciling", "wait"), ioriclient.ResponseMeta{}, nil
			}
			if calls == 2 {
				stale := statusSnapshot(7, 7, "stale", "wait")
				stale.LastVerified = observation(7)
				return stale, ioriclient.ResponseMeta{}, nil
			}
			return readySnapshot(7, time.Minute), ioriclient.ResponseMeta{RequestID: "ready"}, nil
		})
		start := time.Now()
		var progress []string
		result, err := Wait(t.Context(), reads, environmentID, nil, Options{OnStatus: func(update Result) {
			progress = append(progress, update.Status.GetState())
			update.Status.State = "changed-by-listener"
		}})
		if err != nil || result.Revision != 7 || result.Status.GetState() != "ready" || result.Meta.RequestID != "ready" || calls != 3 {
			t.Fatalf("wrong watch result %+v, calls %d, error %v", result, calls, err)
		}
		if time.Since(start) != 4*time.Second || len(progress) != 2 || progress[0] != "reconciling" || progress[1] != "stale" {
			t.Fatalf("unexpected poll timing or progress: %v, %v", time.Since(start), progress)
		}
	})
}

func TestWaitFreshnessUsesResponseRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		reads := statusReaderFunc(func(_ context.Context, _ string, revision *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
			calls++
			if revision == nil || *revision != 7 {
				t.Fatal("receipt revision was not pinned")
			}
			time.Sleep(time.Second)
			if calls == 1 {
				return readySnapshot(7, time.Second), ioriclient.ResponseMeta{RequestID: "expired"}, nil
			}
			return readySnapshot(7, 3*time.Second), ioriclient.ResponseMeta{RequestID: "current"}, nil
		})
		result, err := Wait(t.Context(), reads, environmentID, proto.Int64(7), Options{ExpectedAddress: fixtureAddress()})
		if err != nil || calls != 2 || result.Meta.RequestID != "current" {
			t.Fatalf("a response without remaining freshness ended the wait: %+v, calls %d, error %v", result, calls, err)
		}
		if remaining := time.Until(result.FreshUntil); remaining != 2*time.Second {
			t.Fatalf("freshness remaining = %v, want 2s", remaining)
		}
	})
}

func TestWaitTerminalProjection(t *testing.T) {
	for _, tc := range []struct {
		state, result string
		request       *int64
		rev, desired  int64
		want          error
		exit          int
	}{
		{"spec_absent", "wait", nil, 0, 0, ErrSpecAbsent, 1},
		{"superseded", "superseded", proto.Int64(7), 7, 8, ErrSuperseded, 8},
		{"needs_intervention", "attempt_failed", proto.Int64(7), 7, 7, ErrAttemptFailed, 7},
		{"stale", "attempt_failed", proto.Int64(7), 7, 7, ErrAttemptFailed, 7},
	} {
		t.Run(tc.state, func(t *testing.T) {
			calls := 0
			reads := statusReaderFunc(func(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
				calls++
				return statusSnapshot(tc.rev, tc.desired, tc.state, tc.result), ioriclient.ResponseMeta{RequestID: "terminal"}, nil
			})
			result, err := Wait(t.Context(), reads, environmentID, tc.request, Options{})
			if !errors.Is(err, tc.want) || ExitCode(err) != tc.exit || result.Revision != tc.rev ||
				result.Status.GetState() != tc.state || result.Meta.RequestID != "terminal" || calls != 1 {
				t.Fatalf("wrong terminal result %+v, calls %d, error %v", result, calls, err)
			}
		})
	}
}

func TestWaitRejectsInconsistentProjection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ioriv1.RevisionStatus)
	}{
		{"wrong parent", func(status *ioriv1.RevisionStatus) { status.Address.ProjectId = "prj-other" }},
		{"wrong environment", func(status *ioriv1.RevisionStatus) { status.Address.EnvironmentId = "ien-00000000000000002" }},
		{"older answer", func(status *ioriv1.RevisionStatus) { status.Revision = proto.Int64(6) }},
		{"future answer", func(status *ioriv1.RevisionStatus) {
			status.Revision, status.DesiredRevision = proto.Int64(8), proto.Int64(8)
		}},
		{"superseded ready", func(status *ioriv1.RevisionStatus) { status.DesiredRevision = proto.Int64(8) }},
		{"missing presence", func(status *ioriv1.RevisionStatus) { status.PendingRouteRetirements = nil }},
		{"pending route", func(status *ioriv1.RevisionStatus) { status.PendingRouteRetirements = proto.Int32(1) }},
		{"historical assignment", func(status *ioriv1.RevisionStatus) { status.LastVerified.AssignmentGeneration-- }},
		{"future observation", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.ObservedAt = timestamppb.New(evaluatedAt.Add(6 * time.Second))
		}},
		{"overclaimed freshness", func(status *ioriv1.RevisionStatus) {
			status.FreshUntil = timestamppb.New(evaluatedAt.Add(121 * time.Second))
		}},
		{"overclaimed freshness from historical observation", func(status *ioriv1.RevisionStatus) {
			status.LastVerified.ObservedAt = timestamppb.New(evaluatedAt.Add(-90 * time.Second))
		}},
		{"proof expired exactly at evaluation", func(status *ioriv1.RevisionStatus) {
			status.LastVerified.ObservedAt = timestamppb.New(evaluatedAt.Add(-120 * time.Second))
			status.FreshUntil = timestamppb.New(evaluatedAt)
		}},
		{"empty ready observation", func(status *ioriv1.RevisionStatus) { status.LastObservation.Components = nil }},
		{"failed component", func(status *ioriv1.RevisionStatus) { status.LastObservation.Components[0].State = "failed" }},
		{"pending component", func(status *ioriv1.RevisionStatus) { status.LastVerified.Components[0].State = "pending" }},
		{"unready replicas", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components[0].RequestedReplicas = proto.Int32(3)
			status.LastObservation.Components[0].MatchingReadyReplicas = proto.Int32(2)
		}},
		{"malformed expected digest", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components[0].ExpectedImageDigest = "latest"
		}},
		{"no observed image", func(status *ioriv1.RevisionStatus) { status.LastObservation.Components[0].ObservedImages = nil }},
		{"no matching observed image", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components[0].ObservedImages[0].ImageDigest = "sha256:" + strings.Repeat("c", 64)
		}},
		{"malformed runtime digest", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components[0].ObservedImages[0].RuntimeImageDigest = "sha256:abc"
		}},
		{"duplicate image pair", func(status *ioriv1.RevisionStatus) {
			component := status.LastObservation.Components[0]
			component.ObservedImages = append(component.ObservedImages, proto.CloneOf(component.ObservedImages[0]))
		}},
		{"mismatched expected image", func(status *ioriv1.RevisionStatus) {
			component := status.LastVerified.Components[0]
			component.ExpectedImageDigest = "sha256:" + strings.Repeat("c", 64)
			component.ObservedImages[0].ImageDigest = component.ExpectedImageDigest
		}},
		{"noncanonical component ID", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components[0].ComponentId = "Worker_1"
			status.LastObservation.ReadyComponents[0] = "Worker_1"
		}},
		{"empty component ID", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components[0].ComponentId = ""
			status.LastObservation.ReadyComponents[0] = ""
		}},
		{"missing ready component", func(status *ioriv1.RevisionStatus) { status.LastObservation.ReadyComponents = nil }},
		{"unobserved ready component", func(status *ioriv1.RevisionStatus) { status.LastObservation.ReadyComponents[0] = "other" }},
		{"mismatched verified component", func(status *ioriv1.RevisionStatus) {
			status.LastVerified.Components[0].ComponentId = "other"
			status.LastVerified.ReadyComponents[0] = "other"
		}},
		{"mismatched verified kind", func(status *ioriv1.RevisionStatus) { status.LastVerified.Components[0].Kind = "web" }},
		{"duplicate ready component", func(status *ioriv1.RevisionStatus) {
			other := proto.CloneOf(status.LastObservation.Components[0])
			other.ComponentId = "another"
			status.LastObservation.Components = append(status.LastObservation.Components, other)
			status.LastObservation.ReadyComponents = append(status.LastObservation.ReadyComponents, "worker")
		}},
		{"duplicate observation component", func(status *ioriv1.RevisionStatus) {
			status.LastObservation.Components = append(status.LastObservation.Components, proto.CloneOf(status.LastObservation.Components[0]))
			status.LastObservation.ReadyComponents = append(status.LastObservation.ReadyComponents, "another")
		}},
		{"job with nonsuccess state", func(status *ioriv1.RevisionStatus) { status.LastObservation.Components[0].Kind = "job" }},
		{"job with no current key", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			status.LastObservation.Components[0].RunKey = nil
		}},
		{"job with invalid current key", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			status.LastObservation.Components[0].RunKey = proto.String("invalid/key")
		}},
		{"different current job keys", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			status.LastVerified.Components[0].RunKey = proto.String("other-run")
		}},
		{"job with absent completion", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			status.LastObservation.Components[0].JobCompletedAt = nil
		}},
		{"job with invalid completion", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			status.LastObservation.Components[0].JobCompletedAt = &timestamppb.Timestamp{Nanos: -1}
		}},
		{"job completed after the common observation", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			for _, observation := range []*ioriv1.UserObservation{status.LastObservation, status.LastVerified} {
				observation.Components[0].JobCompletedAt = timestamppb.New(observation.GetObservedAt().AsTime().Add(time.Millisecond))
			}
		}},
		{"job completion changed across observations", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "job")
			status.LastVerified.Components[0].JobCompletedAt = timestamppb.New(evaluatedAt.Add(-time.Hour))
		}},
		{"malformed timestamp", func(status *ioriv1.RevisionStatus) { status.FreshUntil = &timestamppb.Timestamp{Nanos: -1} }},
		{"ready result in handoff", func(status *ioriv1.RevisionStatus) { status.State = "handoff" }},
		{"mixed route", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "web")
			status.LastObservation.Components[0].Route = &ioriv1.RouteStatus{State: "mixed", ServingRevisions: []int64{6, 7}}
		}},
		{"route with no endpoint", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "web")
			status.LastObservation.Components[0].VerifiedEndpoint = nil
		}},
		{"endpoint with forbidden userinfo", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "web")
			status.LastObservation.Components[0].VerifiedEndpoint = proto.String("https://someone@catalog.example/")
		}},
		{"endpoint with unusable port", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "web")
			status.LastObservation.Components[0].VerifiedEndpoint = proto.String("https://catalog.example:65536/health")
		}},
		{"endpoint with no route proof", func(status *ioriv1.RevisionStatus) {
			setReadyKind(status, "web")
			status.LastObservation.Components[0].Route = nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := statusReaderFunc(func(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
				status := readySnapshot(7, time.Minute)
				tc.change(status)
				return status, ioriclient.ResponseMeta{}, nil
			})
			result, err := Wait(t.Context(), reads, environmentID, proto.Int64(7), Options{ExpectedAddress: fixtureAddress(), Timeout: time.Second})
			if !errors.Is(err, ErrInvalidStatus) || ExitCode(err) != 1 || result.Status != nil || !result.FreshUntil.IsZero() {
				t.Fatalf("accepted a contradictory projection: %+v, error %v", result, err)
			}
		})
	}
}

func TestWaitAcceptsCompleteReadyComponentsAtFreshnessLimit(t *testing.T) {
	reads := statusReaderFunc(func(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
		status := readySnapshot(7, 120*time.Second)
		for _, snapshot := range []*ioriv1.UserObservation{status.LastObservation, status.LastVerified} {
			snapshot.Components[0].RequestedReplicas = proto.Int32(2)
			snapshot.Components[0].MatchingReadyReplicas = proto.Int32(2)
			web := proto.CloneOf(snapshot.Components[0])
			web.ComponentId, web.Kind = "web", "web"
			web.Route = &ioriv1.RouteStatus{State: "current", ServingRevisions: []int64{7}}
			web.VerifiedEndpoint = proto.String("https://catalog.example/health")
			web.ObservedImages = append(web.ObservedImages, &ioriv1.ObservedImage{
				ImageDigest: "sha256:" + strings.Repeat("c", 64), RuntimeImageDigest: "sha256:" + strings.Repeat("d", 64),
			})
			job := readyWorker()
			job.ComponentId, job.Kind, job.State = "migrate", "job", "succeeded"
			job.RunKey, job.JobCompletedAt = proto.String("migrate-7"), timestamppb.New(evaluatedAt.Add(-time.Hour))
			internalWeb := readyWorker()
			internalWeb.ComponentId, internalWeb.Kind = "internal", "web"
			snapshot.Components = append(snapshot.Components, web, job, internalWeb)
			snapshot.ReadyComponents = []string{"internal", "migrate", "web", "worker"}
		}
		return status, ioriclient.ResponseMeta{}, nil
	})
	result, err := Wait(t.Context(), reads, environmentID, proto.Int64(7), Options{})
	if err != nil || result.Status.GetResult() != "ready" || result.FreshUntil.IsZero() {
		t.Fatalf("valid proof with complete web, worker and Job was refused: %+v, error %v", result, err)
	}
}

func setReadyKind(status *ioriv1.RevisionStatus, kind string) {
	for _, snapshot := range []*ioriv1.UserObservation{status.LastObservation, status.LastVerified} {
		component := snapshot.Components[0]
		component.Kind = kind
		if kind == "job" {
			component.State = "succeeded"
			component.RunKey = proto.String("migration-7")
			component.JobCompletedAt = timestamppb.New(evaluatedAt)
		} else {
			component.Route = &ioriv1.RouteStatus{State: "current", ServingRevisions: []int64{status.GetRevision()}}
			component.VerifiedEndpoint = proto.String("https://catalog.example/health")
		}
	}
}

func TestWaitHonorsRetryAfterAndClearsRevokedStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		var throttledAt time.Time
		reads := statusReaderFunc(func(_ context.Context, _ string, requested *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
			calls++
			if requested == nil || *requested != 7 {
				t.Fatal("retry changed the revision")
			}
			switch calls {
			case 1:
				return statusSnapshot(7, 7, "partial", "wait"), ioriclient.ResponseMeta{RequestID: "first"}, nil
			case 2:
				throttledAt = time.Now()
				return nil, ioriclient.ResponseMeta{RetryAfter: 7 * time.Second}, &ioriclient.APIError{
					HTTPStatus: http.StatusTooManyRequests, Code: codes.ResourceExhausted, Reason: "RATE_LIMITED", Retryable: true,
				}
			default:
				return nil, ioriclient.ResponseMeta{RequestID: "forbidden"}, &ioriclient.APIError{
					HTTPStatus: http.StatusForbidden, Code: codes.PermissionDenied, Reason: "FORBIDDEN_ACTION",
				}
			}
		})
		result, err := Wait(t.Context(), reads, environmentID, proto.Int64(7), Options{})
		if ExitCode(err) != 4 || result.Status != nil || result.Meta.RequestID != "forbidden" || calls != 3 || time.Since(throttledAt) != 7*time.Second {
			t.Fatalf("unexpected retry or status after revocation: %+v, calls %d, error %v", result, calls, err)
		}
	})
}

func TestWaitDefersRetryOnlyWithinBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		reads := statusReaderFunc(func(ctx context.Context, _ string, _ *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != 5*time.Second {
				t.Fatalf("request exceeded wait deadline %v", deadline)
			}
			return nil, ioriclient.ResponseMeta{RetryAfter: time.Minute}, &ioriclient.APIError{
				HTTPStatus: http.StatusServiceUnavailable, Code: codes.Unavailable, Reason: "DEPENDENCY_UNAVAILABLE", Retryable: true,
			}
		})
		start := time.Now()
		result, err := Wait(t.Context(), reads, environmentID, proto.Int64(7), Options{Timeout: 5 * time.Second})
		if !errors.Is(err, context.DeadlineExceeded) || ExitCode(err) != 9 || calls != 1 || result.Revision != 7 || time.Since(start) != 5*time.Second {
			t.Fatalf("wrong timeout result: %+v, calls %d, error %v", result, calls, err)
		}
	})
}

func TestWaitCanceledDoesNotAcceptConcurrentReady(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reads := statusReaderFunc(func(ctx context.Context, _ string, _ *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 15*time.Second {
			t.Fatalf("request exceeded network deadline %v", deadline)
		}
		cancel()
		return readySnapshot(7, time.Minute), ioriclient.ResponseMeta{}, nil
	})
	result, err := Wait(ctx, reads, environmentID, proto.Int64(7), Options{})
	if !errors.Is(err, context.Canceled) || ExitCode(err) != 130 || result.Status != nil || !result.FreshUntil.IsZero() {
		t.Fatalf("canceled wait accepted concurrent success: %+v, error %v", result, err)
	}
}

func TestWaitBoundsConsecutiveTransientRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		reads := statusReaderFunc(func(ctx context.Context, _ string, _ *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
			calls++
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) != 15*time.Second {
				t.Fatalf("request deadline = %v, want 15s from now", deadline)
			}
			return nil, ioriclient.ResponseMeta{}, &ioriclient.APIError{
				HTTPStatus: http.StatusServiceUnavailable, Code: codes.Unavailable, Reason: "DEPENDENCY_UNAVAILABLE", Retryable: true,
			}
		})
		_, err := Wait(t.Context(), reads, environmentID, proto.Int64(7), Options{})
		if ExitCode(err) != 10 || calls != 6 {
			t.Fatalf("temporary error %v after %d attempts, want 6", err, calls)
		}
	})
}

func TestWaitNeverReturnsConsumedReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reads := statusReaderFunc(func(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
			time.Sleep(time.Second)
			return readySnapshot(7, time.Second), ioriclient.ResponseMeta{}, nil
		})
		start := time.Now()
		result, err := Wait(t.Context(), reads, environmentID, nil, Options{})
		if ExitCode(err) != 9 || result.Status != nil || result.Revision != 7 || !result.FreshUntil.IsZero() || time.Since(start) != 10*time.Minute {
			t.Fatalf("consumed ready response was retained: %+v, elapsed %v, error %v", result, time.Since(start), err)
		}
	})
}

func fixtureAddress() *ioriv1.EnvironmentAddress {
	return &ioriv1.EnvironmentAddress{AccountId: "acc-test", ProjectId: "prj-test", ApplicationId: "iap-00000000000000001", EnvironmentId: environmentID}
}

func statusSnapshot(revision, desired int64, state, result string) *ioriv1.RevisionStatus {
	snapshot := &ioriv1.RevisionStatus{
		Address: fixtureAddress(), Revision: proto.Int64(revision), DesiredRevision: proto.Int64(desired),
		EvaluatedAt: timestamppb.New(evaluatedAt), State: state, Result: result, NextAction: "wait", PendingRouteRetirements: proto.Int32(0),
	}
	if result == "attempt_failed" {
		snapshot.LastObservation = observation(revision)
		snapshot.CurrentAssignmentGeneration = proto.Int64(2)
		snapshot.RecordedOutcome = &ioriv1.RecordedFailure{Result: result, AssignmentGeneration: 2,
			ObservedAt: snapshot.LastObservation.ObservedAt, ReportOperationId: snapshot.LastObservation.ReportOperationId}
	}
	return snapshot
}

func readySnapshot(revision int64, freshness time.Duration) *ioriv1.RevisionStatus {
	snapshot := statusSnapshot(revision, revision, "ready", "ready")
	snapshot.CurrentAssignmentGeneration = proto.Int64(2)
	snapshot.NextAction = "none"
	snapshot.FreshUntil = timestamppb.New(evaluatedAt.Add(freshness))
	snapshot.LastObservation = observation(revision)
	snapshot.LastVerified = observation(revision)
	return snapshot
}

func observation(revision int64) *ioriv1.UserObservation {
	return &ioriv1.UserObservation{SpecRevision: revision, AssignmentGeneration: 2, ReportOperationId: "ior00000000000000001",
		ReportRequestId: "74965bbc-2bd3-47d7-9904-9aae23d2c501", ObservedAt: timestamppb.New(evaluatedAt), ReceivedAt: timestamppb.New(evaluatedAt),
		ReadyComponents: []string{"worker"},
		Components:      []*ioriv1.ComponentStatus{readyWorker()}}
}

func readyWorker() *ioriv1.ComponentStatus {
	expected := "sha256:" + strings.Repeat("a", 64)
	return &ioriv1.ComponentStatus{ComponentId: "worker", Kind: "worker", State: "ready", ExpectedImageDigest: expected,
		ObservedImages: []*ioriv1.ObservedImage{{ImageDigest: expected, RuntimeImageDigest: "sha256:" + strings.Repeat("b", 64)}}}
}

func TestConfirmedSuspensionMatchesAbsenceOfServingInstances(t *testing.T) {
	base := readySnapshot(8, time.Minute)
	base.State, base.Result, base.LastVerified = "suspended", "suspended", nil
	base.LastObservation.ReadyComponents = nil
	component := base.LastObservation.Components[0]
	component.State, component.ObservedImages = "suspended", nil
	component.RequestedReplicas, component.MatchingReadyReplicas = proto.Int32(0), proto.Int32(0)
	if !validProjection(base, environmentID, 8, fixtureAddress()) {
		t.Fatal("rejected a fresh, stopped worker")
	}
	for name, change := range map[string]func(*ioriv1.RevisionStatus, *ioriv1.ComponentStatus){
		"no request count":    func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) { c.RequestedReplicas = nil },
		"unknown ready count": func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) { c.MatchingReadyReplicas = nil },
		"running replica":     func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) { c.MatchingReadyReplicas = proto.Int32(1) },
		"ready state":         func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) { c.State = "ready" },
		"job":                 func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) { c.Kind = "job" },
		"job field":           func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) { c.RunKey = proto.String("run") },
		"endpoint": func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) {
			c.VerifiedEndpoint = proto.String("https://example.test")
		},
		"images": func(_ *ioriv1.RevisionStatus, c *ioriv1.ComponentStatus) {
			c.ObservedImages = readyWorker().ObservedImages
		},
		"expired": func(s *ioriv1.RevisionStatus, _ *ioriv1.ComponentStatus) { s.FreshUntil = s.EvaluatedAt },
		"future": func(s *ioriv1.RevisionStatus, _ *ioriv1.ComponentStatus) {
			s.FreshUntil = timestamppb.New(evaluatedAt.Add(121 * time.Second))
		},
		"retiring route": func(s *ioriv1.RevisionStatus, _ *ioriv1.ComponentStatus) { s.PendingRouteRetirements = proto.Int32(1) },
		"old generation": func(s *ioriv1.RevisionStatus, _ *ioriv1.ComponentStatus) { s.LastObservation.AssignmentGeneration++ },
	} {
		t.Run(name, func(t *testing.T) {
			s := proto.CloneOf(base)
			change(s, s.LastObservation.Components[0])
			if validProjection(s, environmentID, 8, fixtureAddress()) || ioriclient.ValidSuspension(s) {
				t.Fatal("accepted contradictory suspension evidence")
			}
		})
	}
}
