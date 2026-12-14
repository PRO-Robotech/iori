// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestObserveRolloutStatusUsesFirstCommonMillisecondAndFreshCapture(t *testing.T) {
	fixture, input := newCoordinatedSampleFixture(t)
	for _, count := range []int{1, 2} {
		fixture.calls = nil
		got, err := ObserveRolloutStatus(t.Context(), fixture, fixture, input)
		if err != nil || !got.ObservedAt.Equal(fixture.point) || !got.Workload.Selection.ObservedAt.Equal(fixture.point) ||
			!slices.Equal(got.Workload.Selection.InstanceIDs, []string{"pod-b", "pod-a"}) || got.Route.SnapshotID != "active" ||
			len(got.Route.Route.Destinations) != 3 || !slices.Equal(fixture.calls, []string{"begin", "capture", "finish"}) ||
			len(fixture.captureIDs) != count {
			t.Fatalf("coordinated observation = %+v, %v, sequence %v", got, err, fixture.calls)
		}
	}
	if fixture.captureIDs[0] == "" || fixture.captureIDs[0] == fixture.captureIDs[1] {
		t.Fatalf("two observation brackets reused capture request IDs: %v", fixture.captureIDs)
	}
}

func TestObserveRolloutStatusUsesExactPartialReadySetAndRetainsDrainingDestinations(t *testing.T) {
	fixture, input := newCoordinatedSampleFixture(t)
	fixture.evidence.Route.Destinations[1].Accepting = false
	fixture.evidence.Route.Destinations[1].InFlight = 1
	fixture.workload.Selection.InstanceIDs = []string{"pod-b"}

	got, err := ObserveRolloutStatus(t.Context(), fixture, fixture, input)
	if err != nil || !got.ObservedAt.Equal(fixture.point) || !slices.Equal(got.Workload.Selection.InstanceIDs, []string{"pod-b"}) ||
		got.Route.SnapshotID != "active" || got.Route.Route == nil || !slices.Equal(fixture.calls, []string{"begin", "capture", "finish"}) {
		t.Fatalf("partial coordinated observation = %+v, %v, sequence %v", got, err, fixture.calls)
	}
	destinations := got.Route.Route.Destinations
	if len(destinations) != 3 || destinations[2].Backend.PodUID != "old-pod" || destinations[2].Accepting ||
		destinations[2].InFlight != 1 || destinations[2].Instance == nil || destinations[2].Instance.Revision != input.Sampling.Fence.Revision-1 {
		t.Fatalf("in-flight historical destination missing from the active snapshot: %+v", destinations)
	}
}

func TestObserveRolloutStatusPreservesReadyInstancesOutsideTheAcceptingPool(t *testing.T) {
	fixture, input := newCoordinatedSampleFixture(t)
	fixture.evidence.Route.Destinations = slices.Delete(fixture.evidence.Route.Destinations, 1, 2)

	got, err := ObserveRolloutStatus(t.Context(), fixture, fixture, input)
	if err != nil || !slices.Equal(got.Workload.Selection.InstanceIDs, []string{"pod-b", "pod-a"}) ||
		got.Route.Route == nil || len(got.Route.Route.Destinations) != 2 ||
		got.Route.Route.Destinations[0].Backend.PodUID != "pod-b" || !got.Route.Route.Destinations[0].Accepting {
		t.Fatalf("coordinated observation lost a Ready replica or changed the accepting pool: %+v, %v", got, err)
	}
}

func TestObserveRolloutStatusUsesSamplerBoundaryWithinTheRouteInterval(t *testing.T) {
	fixture, input := newCoordinatedSampleFixture(t)
	fixture.evidence.ValidFrom = fixture.window.NotBefore.Add(-3 * time.Millisecond)
	fixture.evidence.Route.Probe.StartedAt = fixture.window.NotBefore.Add(-2 * time.Millisecond)
	fixture.evidence.Route.Probe.CompletedAt = fixture.window.NotBefore.Add(-time.Millisecond)
	fixture.point = fixture.window.NotBefore
	fixture.workload.Selection.ObservedAt = fixture.point
	got, err := ObserveRolloutStatus(t.Context(), fixture, fixture, input)
	if err != nil || !got.ObservedAt.Equal(fixture.window.NotBefore) {
		t.Fatalf("sampled a point before the native bracket: %+v, %v", got, err)
	}
}

func TestObserveRolloutStatusRejectsUnboundOrDisjointRouteEvidence(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*coordinatedSampleFixture)
	}{
		{"previous route version", func(f *coordinatedSampleFixture) { f.evidence.Route.RouteVersion = "old" }},
		{"other target", func(f *coordinatedSampleFixture) { f.evidence.Target.TargetID = "other-target" }},
		{"other component", func(f *coordinatedSampleFixture) { f.evidence.Route.ComponentID = "other-component" }},
		{"previous fence", func(f *coordinatedSampleFixture) { f.evidence.Route.InstalledFence.Generation-- }},
		{"old capture reused", func(f *coordinatedSampleFixture) {
			f.evidence.ValidFrom = f.window.NotBefore.Add(-4 * time.Millisecond)
			f.evidence.Route.Probe.StartedAt = f.window.NotBefore.Add(-3 * time.Millisecond)
			f.evidence.Route.Probe.CompletedAt = f.window.NotBefore.Add(-2 * time.Millisecond)
			f.evidence.MeasuredAt = f.window.NotBefore.Add(-time.Millisecond)
			f.evidence.ValidThrough = f.evidence.MeasuredAt
		}},
		{"no whole millisecond after the probe", func(f *coordinatedSampleFixture) {
			f.evidence.MeasuredAt = f.point.Add(-time.Nanosecond)
			f.evidence.ValidThrough = f.evidence.MeasuredAt
		}},
		{"failed HTTPS probe", func(f *coordinatedSampleFixture) { f.evidence.Route.Probe.HTTPStatus = http.StatusBadGateway }},
		{"unverified TLS probe", func(f *coordinatedSampleFixture) { f.evidence.Route.Probe.TLSVerified = false }},
		{"wrong probe snapshot", func(f *coordinatedSampleFixture) { f.evidence.Route.Probe.SnapshotID = "other" }},
		{"probe hit an old backend", func(f *coordinatedSampleFixture) {
			f.evidence.Route.Probe.Backend = f.evidence.Route.Destinations[2].Backend
		}},
		{"no accepting backend", func(f *coordinatedSampleFixture) {
			f.evidence.Route.Destinations[0].Accepting = false
			f.evidence.Route.Destinations[1].Accepting = false
		}},
		{"more accepting backends than declared", func(f *coordinatedSampleFixture) {
			f.evidence.Route.Destinations[2].Accepting = true
			f.evidence.Route.Destinations[2].Instance.Revision = f.input.Sampling.Fence.Revision
		}},
		{"duplicate backend", func(f *coordinatedSampleFixture) { f.evidence.Route.Destinations[1] = f.evidence.Route.Destinations[0] }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, input := newCoordinatedSampleFixture(t)
			test.edit(fixture)
			got, err := ObserveRolloutStatus(t.Context(), fixture, fixture, input)
			if !errors.Is(err, routeledger.ErrUnavailable) || !got.ObservedAt.IsZero() || !slices.Equal(fixture.calls, []string{"begin", "capture"}) {
				t.Fatalf("invalid HTTPS evidence entered the finish phase: %v, %v", err, fixture.calls)
			}
		})
	}
}

func TestObserveRolloutStatusRejectsAnInexactWorkloadObservation(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*coordinatedSampleFixture)
	}{
		{"wrong point", func(f *coordinatedSampleFixture) {
			f.workload.Selection.ObservedAt = f.point.Add(-time.Millisecond)
		}},
		{"historical workload ID", func(f *coordinatedSampleFixture) { f.workload.Selection.InstanceIDs = []string{"pod-b", "old-pod"} }},
		{"duplicate workload ID", func(f *coordinatedSampleFixture) { f.workload.Selection.InstanceIDs = []string{"pod-b", "pod-b"} }},
		{"missing ready ID", func(f *coordinatedSampleFixture) { f.workload.Selection.InstanceIDs = []string{"pod-b"} }},
		{"no ready IDs", func(f *coordinatedSampleFixture) { f.workload.Selection.InstanceIDs = nil }},
		{"too many ready IDs", func(f *coordinatedSampleFixture) {
			f.workload.Selection.InstanceIDs = []string{"pod-b", "pod-a", "extra"}
		}},
		{"invalid extra ready ID", func(f *coordinatedSampleFixture) {
			f.evidence.Route.Destinations = slices.Delete(f.evidence.Route.Destinations, 1, 2)
			f.workload.Selection.InstanceIDs = []string{"pod-b", "invalid /"}
		}},
		{"wrong partial ready ID", func(f *coordinatedSampleFixture) {
			f.evidence.Route.Destinations = slices.Delete(f.evidence.Route.Destinations, 1, 2)
			f.workload.Selection.InstanceIDs = []string{"pod-a"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, input := newCoordinatedSampleFixture(t)
			test.edit(fixture)
			got, err := ObserveRolloutStatus(t.Context(), fixture, fixture, input)
			if !errors.Is(err, routeledger.ErrUnavailable) || !got.ObservedAt.IsZero() || !slices.Equal(fixture.calls, []string{"begin", "capture", "finish"}) {
				t.Fatalf("inexact workload observation accepted: %+v, %v, %v", got, err, fixture.calls)
			}
		})
	}
}

type coordinatedSampleFixture struct {
	t          *testing.T
	input      CoordinatedSampleRequest
	window     rolloutsampler.Window
	evidence   statusevidence.ReadEvidence
	workload   rolloutsampler.Observation
	point      time.Time
	calls      []string
	captureIDs []string
}

func newCoordinatedSampleFixture(t *testing.T) (*coordinatedSampleFixture, CoordinatedSampleRequest) {
	t.Helper()
	scope, edit := testEdit()
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "routes", TargetID: scope.TargetID}, {Kind: "workloads", TargetID: edit.Slot.TargetID},
	})
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	fence := edit.Fence
	fence.TargetsDigest = digest
	input := CoordinatedSampleRequest{Scope: scope, ComponentID: "web", WorkloadTargetID: edit.Slot.TargetID,
		Sampling: rolloutsampler.Request{Fence: fence, ProtectedTargets: targets, Replicas: 2}}
	start := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Second)
	window := rolloutsampler.Window{ID: "window", NotBefore: start, ExpiresAt: start.Add(rolloutsampler.WindowLifetime)}
	validFrom, point := start.Add(2*time.Millisecond+350*time.Microsecond), start.Add(4*time.Millisecond)
	measuredAt := point.Add(60 * time.Microsecond)
	makeDestination := func(id string, accepting bool) statusevidence.Destination {
		backend := statusevidence.Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: id}
		instance := &statusevidence.Instance{Backend: backend, InstanceID: id, Generation: fence.Generation, Revision: fence.Revision,
			ImageDigest: "sha256:" + strings.Repeat("a", 64), RuntimeImageDigest: "sha256:" + strings.Repeat("b", 64),
			AppliedFingerprint: "sha256:" + strings.Repeat("c", 64)}
		destination := statusevidence.Destination{ID: id, Backend: backend, Instance: instance, Accepting: accepting}
		if !accepting {
			instance.Revision--
			destination.InFlight = 1
		}
		return destination
	}
	destinations := []statusevidence.Destination{makeDestination("pod-b", true), makeDestination("pod-a", true), makeDestination("old-pod", false)}
	route := &statusevidence.Route{RouteID: scope.RouteID, RouteVersion: scope.RouteVersion, ComponentID: input.ComponentID,
		Endpoint: "https://service.test/ready", EdgeConfigVersion: "edge-19",
		InstalledFence: &statusevidence.Fence{Generation: fence.Generation, Revision: fence.Revision}, Destinations: destinations,
		Probe: &statusevidence.Probe{ID: "probe", SnapshotID: "active", EdgeConfigVersion: "edge-19", Backend: destinations[0].Backend,
			StartedAt: validFrom.Add(time.Nanosecond), CompletedAt: point.Add(-100 * time.Microsecond), TLSVerified: true, HTTPStatus: http.StatusOK}}
	evidence := statusevidence.ReadEvidence{Kind: statusevidence.KindRoute, Result: statusevidence.Confirmed,
		Target: store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}, SnapshotID: "active", Route: route,
		ValidFrom: validFrom, ValidThrough: measuredAt, MeasuredAt: measuredAt, ReadAt: measuredAt.Add(time.Microsecond)}
	return &coordinatedSampleFixture{t: t, input: input, evidence: evidence, window: window, point: point,
		workload: rolloutsampler.Observation{SnapshotID: "workload", Selection: routeledger.PoolSelection{
			ObservedAt: point, InstanceIDs: []string{"pod-b", "pod-a"}}}}, input
}

func (f *coordinatedSampleFixture) BeginSample(_ context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request) (rolloutsampler.Window, error) {
	f.calls = append(f.calls, "begin")
	f.checkSample(scope, target, request)
	return f.window, nil
}

func (f *coordinatedSampleFixture) FinishSample(_ context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
	f.calls = append(f.calls, "finish")
	f.checkSample(scope, target, request)
	if window != f.window || !at.Equal(f.point) {
		f.t.Fatalf("wrong window or point: %+v, %v, want %v", window, at, f.point)
	}
	return f.workload, nil
}

func (f *coordinatedSampleFixture) checkSample(scope routeledger.Scope, target string, request rolloutsampler.Request) {
	f.t.Helper()
	if scope != f.input.Scope || target != f.input.WorkloadTargetID || request.Fence != f.input.Sampling.Fence ||
		request.Replicas != f.input.Sampling.Replicas || !slices.Equal(request.ProtectedTargets, f.input.Sampling.ProtectedTargets) {
		f.t.Fatalf("wrong workload request: %+v", request)
	}
}

func (f *coordinatedSampleFixture) CaptureActive(_ context.Context, query routeledger.ActiveQuery,
	controllerID, requestID string) (statusevidence.ReadEvidence, error) {
	f.calls = append(f.calls, "capture")
	f.captureIDs = append(f.captureIDs, requestID)
	fence := f.input.Sampling.Fence
	if query.Scope != f.input.Scope || query.ComponentID != f.input.ComponentID || query.Generation != fence.Generation ||
		query.Revision != fence.Revision || query.TargetsDigest != fence.TargetsDigest || controllerID != fence.ControllerID || requestID == "" {
		f.t.Fatalf("wrong active capture request: %+v, %q", query, controllerID)
	}
	return f.evidence, nil
}
