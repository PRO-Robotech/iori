//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRoutedStatusUsesAllBoundReadyInstances(t *testing.T) {
	for _, tt := range []struct {
		name, state    string
		ready, serving int
	}{
		{name: "three ready with a smaller accepting pool", state: "ready", ready: 3, serving: 2},
		{name: "one ready with a successful HTTPS probe", state: "pending", ready: 1, serving: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newRoutedStatusFixture(t, tt.ready, tt.serving, nil)
			at, row, err := f.collect()
			if err != nil || !at.Equal(f.query.ObservedAt) || row.GetKind() != "web" ||
				row.GetComponentId() != f.query.ComponentID || row.GetState() != tt.state ||
				len(row.GetReadyInstances()) != tt.ready || len(row.GetRoute().GetActiveDestinations()) != tt.serving {
				t.Fatalf("collection = %v, %v, %v", at, row, err)
			}
			for i, claim := range row.GetReadyInstances() {
				if claim.GetInstanceId() != f.query.InstanceIDs[i] || claim.GetRevision() != f.query.Scope.SpecRevision ||
					claim.GetRuntimeImageDigest() != testWorkloadDigest("b") {
					t.Fatalf("Ready claim %d = %v", i, claim)
				}
			}
			route := row.GetRoute()
			if route.GetProbeHttpStatus() != 204 || route.GetProbeVerifiedRevision() != f.query.Scope.SpecRevision ||
				route.GetDestinationSnapshotId() != f.observed.Route.SnapshotID || route.GetEndpoint() != f.profile.Endpoint {
				t.Fatalf("HTTPS claim = %v", route)
			}
		})
	}
}

func TestRoutedStatusUsesOnlyTheAcceptingSuccessorProfile(t *testing.T) {
	f := newRoutedStatusFixtureSlot(t, 3, 3, true, nil)
	at, row, err := f.collect()
	if err != nil || !at.Equal(f.query.ObservedAt) || row.GetState() != "ready" ||
		len(row.GetReadyInstances()) != 3 || f.routeReads != 2 || f.snapshotReads != 1 {
		t.Fatalf("successor status = %v, %v, %v, route reads = %d, snapshot reads = %d", at, row, err, f.routeReads, f.snapshotReads)
	}
	f.profile.SuccessorReadback = nil
	if _, row, err := f.collect(); !errors.Is(err, errRoutedStatusEvidence) || row != nil || f.snapshotReads != 1 {
		t.Fatalf("unconfigured successor readback produced status or used the other reader: %v, %v", row, err)
	}
	pinErr := errors.New("successor peer did not match the installed pin")
	f.profile.SuccessorReadback = statusSnapshotReaderFunc(func(context.Context, effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
		return nil, pinErr
	})
	if _, row, err := f.collect(); !errors.Is(err, pinErr) || row != nil || f.snapshotReads != 1 {
		t.Fatalf("successor pin failure produced status or used the other reader: %v, %v", row, err)
	}
}

func TestRoutedStatusRejectsChangedRouteAcrossReadback(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*routedStatusFixture)
	}{
		{name: "edge", change: func(f *routedStatusFixture) { f.edge++ }},
		{name: "pool command", change: func(f *routedStatusFixture) { f.pool = "different-pool" }},
		{name: "slot epoch", change: func(f *routedStatusFixture) { f.slot().Epoch++ }},
		{name: "slot edit", change: func(f *routedStatusFixture) { f.slot().Edit.CommandID = "different-edit" }},
		{name: "accepting slot", change: func(f *routedStatusFixture) {
			candidate := &f.slots[1]
			candidate.Epoch, candidate.Edit, candidate.Result, candidate.SettledAt =
				f.slot().Epoch, f.slot().Edit, f.slot().Result, f.slot().SettledAt
			*f.slot().Accepting, *candidate.Accepting = false, true
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newRoutedStatusFixture(t, 3, 3, nil)
			f.afterSnapshotRead = func() { tt.change(f) }
			if at, row, err := f.collect(); !errors.Is(err, errRoutedStatusEvidence) || !at.IsZero() || row != nil || f.routeReads != 2 {
				t.Fatalf("route changed after capture: status = %v, %v, %v, route reads = %d", at, row, err, f.routeReads)
			}
		})
	}
}

func TestRoutedStatusRejectsLateReadback(t *testing.T) {
	f := newRoutedStatusFixture(t, 3, 3, nil)
	at := f.query.ObservedAt.Add(-routeledger.PoolObservationLifetime).Add(-time.Second)
	f.observed.ObservedAt, f.observed.Workload.Selection.ObservedAt = at, at
	f.observed.Route.ValidFrom, f.observed.Route.ValidThrough = at, at
	if _, row, err := f.collect(); !errors.Is(err, context.DeadlineExceeded) || row != nil || f.snapshotReads != 0 {
		t.Fatalf("expired capture was eligible for readback: %v, %v", row, err)
	}

	f = newRoutedStatusFixture(t, 3, 3, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.afterSnapshotRead = cancel
	if _, row, err := f.profile.collect(ctx, f.live, f.enrollment); !errors.Is(err, context.Canceled) || row != nil || f.routeReads != 1 {
		t.Fatalf("canceled readback became status evidence: %v, %v", row, err)
	}
}

func TestRoutedStatusPreservesDrainingDestinations(t *testing.T) {
	for _, tt := range []struct {
		name     string
		previous bool
	}{
		{name: "unmatched current"},
		{name: "previous revision", previous: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newRoutedStatusFixture(t, 3, 2, nil)
			dest := f.observed.Route.Route.Destinations[0]
			instance := *dest.Instance
			instance.InstanceID = "pod-draining"
			instance.Backend.PodUID = instance.InstanceID
			if tt.previous {
				instance.Generation--
				instance.Revision--
				instance.ImageDigest = testWorkloadDigest("d")
				instance.AppliedFingerprint = testWorkloadDigest("e")
			}
			dest.ID, dest.Accepting, dest.InFlight = "destination-draining", false, 1
			dest.Backend, dest.Instance = instance.Backend, &instance
			route := f.observed.Route.Route
			route.Destinations = append(route.Destinations, dest)
			_, row, err := f.collect()
			destinations := row.GetRoute().GetActiveDestinations()
			if err != nil || row.GetState() != "pending" || len(row.GetReadyInstances()) != 3 || len(destinations) != 3 {
				t.Fatalf("draining collection = %v, %v", row, err)
			}
			if !proto.Equal(destinations[2], workloadInstanceClaim(instance)) || row.GetRoute().GetProbeVerifiedRevision() != f.query.Scope.SpecRevision {
				t.Fatalf("draining or probe attribution changed: %v", row)
			}
		})
	}
}

func TestRoutedStatusKeepsWorkloadPendingWhileOtherSlotDrains(t *testing.T) {
	f := newRoutedStatusFixtureSlot(t, 3, 3, true, nil)
	serving := f.slots[1]
	olderEdit := *serving.Edit
	olderEdit.Pair.Revision--
	f.slot().Epoch, f.slot().Edit, f.slot().Result, f.slot().SettledAt, f.slot().InFlight =
		serving.Epoch, &olderEdit, serving.Result, serving.SettledAt, 1
	if _, row, err := f.collect(); err != nil || row.GetState() != "pending" {
		t.Fatalf("a draining slot was treated as a complete Ready route: %v, %v", row, err)
	}
}

func TestRoutedStatusRejectsMismatchedEvidence(t *testing.T) {
	for _, tt := range []struct {
		name        string
		changeFacts func(*effectreadback.NativeWorkloadSnapshotInput)
		change      func(*routedStatusFixture)
	}{
		{name: "different snapshot", change: func(f *routedStatusFixture) { f.bound.SnapshotID = "other-snapshot" }},
		{name: "different point", change: func(f *routedStatusFixture) { f.bound.ValidFrom = f.bound.ValidFrom.Add(-time.Millisecond) }},
		{name: "different scope", change: func(f *routedStatusFixture) { f.bound.Scope.AssignmentGeneration++ }},
		{name: "different evidence target", change: func(f *routedStatusFixture) { f.bound.TargetID = f.settings.BootstrapTargetID }},
		{name: "different Pod set", change: func(f *routedStatusFixture) { f.bound.InstanceIDs = []string{"pod-other"} }},
		{name: "missing slot epoch", change: func(f *routedStatusFixture) { f.bound.Data = f.native.Data }},
		{name: "different slot epoch", change: func(f *routedStatusFixture) { f.slot().Epoch++ }},
		{name: "previous slot edit", change: func(f *routedStatusFixture) { f.slot().Edit.Pair.Revision-- }},
		{name: "different capture edge", change: func(f *routedStatusFixture) { f.observed.Route.Route.EdgeConfigVersion = "edge-1" }},
		{name: "uncertain destination traffic", change: func(f *routedStatusFixture) { f.observed.Route.Route.Destinations[0].InFlight = -1 }},
		{name: "mixed accepting pool", change: func(f *routedStatusFixture) {
			route := f.observed.Route.Route
			destination := route.Destinations[0]
			instance := *destination.Instance
			instance.InstanceID, instance.Backend.PodUID = "foreign-pod", "foreign-pod"
			destination.ID, destination.Backend, destination.Instance = "foreign-route", instance.Backend, &instance
			route.Destinations = append(route.Destinations, destination)
		}},
		{name: "foreign Deployment UID", changeFacts: func(in *effectreadback.NativeWorkloadSnapshotInput) {
			in.Instances[0].WorkloadUID = "another-deployment"
		}},
		{name: "foreign cluster", changeFacts: func(in *effectreadback.NativeWorkloadSnapshotInput) {
			in.ClusterID = "another-cluster"
			in.Instances[0].Backend.ClusterID = in.ClusterID
		}},
		{name: "different binding version", changeFacts: func(in *effectreadback.NativeWorkloadSnapshotInput) {
			in.Instances[0].Bindings[0].Version = "3"
		}},
		{name: "different declaration digest", changeFacts: func(in *effectreadback.NativeWorkloadSnapshotInput) {
			in.Instances[0].ImageDigest = testWorkloadDigest("f")
		}},
		{name: "different applied fingerprint", changeFacts: func(in *effectreadback.NativeWorkloadSnapshotInput) {
			in.Instances[0].AppliedFingerprint = testWorkloadDigest("f")
		}},
		{name: "inconsistent runtime image", change: func(f *routedStatusFixture) {
			f.observed.Route.Route.Destinations[0].Instance.RuntimeImageDigest = testWorkloadDigest("d")
		}},
		{name: "unrecorded probe snapshot", change: func(f *routedStatusFixture) {
			f.observed.Route.Route.Probe.SnapshotID = "other-snapshot"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newRoutedStatusFixture(t, 1, 1, tt.changeFacts)
			if tt.change != nil {
				tt.change(f)
			}
			at, row, err := f.collect()
			if !errors.Is(err, errRoutedStatusEvidence) || !at.IsZero() || row != nil {
				t.Fatalf("invalid evidence returned %v, %v, %v", at, row, err)
			}
		})
	}
}

type routedStatusFixture struct {
	*routedFixture
	profile                   RoutedStatusProfile
	query                     effectreadback.WorkloadSnapshotQuery
	native, bound             effectreadback.WorkloadSnapshot
	observed                  rolloutbridge.CoordinatedObservation
	slotTargetID              string
	routeReads, snapshotReads int
	afterSnapshotRead         func()
}

func newRoutedStatusFixture(t *testing.T, ready, serving int, changeFacts func(*effectreadback.NativeWorkloadSnapshotInput)) *routedStatusFixture {
	t.Helper()
	return newRoutedStatusFixtureSlot(t, ready, serving, false, changeFacts)
}

func newRoutedStatusFixtureSlot(t *testing.T, ready, serving int, successor bool, changeFacts func(*effectreadback.NativeWorkloadSnapshotInput)) *routedStatusFixture {
	t.Helper()
	f := &routedStatusFixture{routedFixture: newRoutedFixture(t)}
	owner := f.enrollment.Owners[2]
	owner.Target.TargetID = "routed-evidence"
	f.enrollment.Owners = append(f.enrollment.Owners, owner)
	slices.SortFunc(f.enrollment.Owners, func(a, b Owner) int {
		return store.CompareFenceTargets(a.Target, b.Target)
	})
	desired := proto.CloneOf(f.live.GetCurrent().GetSpec())
	f.setTarget(activeMode, 2, 7)
	component := desired.Components[0]
	component.Replicas = proto.Int32(3)
	binding := statusevidence.Binding{Kind: "config", ID: "icf-00000000000000001", Version: "2", Slot: "LOG_LEVEL"}
	component.Bindings = []*ioriv1.EnvBinding{{Kind: binding.Kind, EnvName: binding.Slot, Key: "log.level",
		Ref: &ioriv1.ExternalRef{Id: binding.ID, Version: binding.Version}}}
	declaration := ordinaryWorkloadFixture{t: t, target: f.live}
	declaration.setDeclaration(desired)
	b, intent, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	selected := b.chosen
	if successor {
		selected = 1 - selected
	}
	physical := b.Slots[selected]
	at := time.Now().UTC().Truncate(time.Millisecond)
	f.slotTargetID = physical.TargetID
	f.registered, f.edge, f.pool = true, 2, "accepting-pool"
	f.owners[1].open, f.owners[1].pair = true, intent.Pair
	head := &f.slots[selected]
	head.Epoch, head.Result, head.SettledAt = 3, routeledger.SlotApplied, at.Add(-time.Second).Format(ownerTimeLayout)
	head.Edit = &routedSlotEdit{Pair: intent.Pair, ControllerID: b.route.ControllerID,
		CommandID: "applied-route-edit", ChangeDigest: testWorkloadDigest("d")}
	*head.Accepting = true
	routeIndex := ownerIndex(f.enrollment, "routes", b.RouteTargetID)
	f.enrollment.Owners[routeIndex].Transport = ordinaryOwnerTransportFunc(func(ctx context.Context, raw []byte) ([]byte, int, error) {
		request := f.request(raw, f.owners[1])
		if request.Action != "read-rollout" {
			t.Fatalf("status attempted route effect %s", request.Action)
		}
		f.routeReads++
		return f.routedFixture.routeControl(ctx, raw)
	})
	f.query = effectreadback.WorkloadSnapshotQuery{
		WorkloadSelection: effectreadback.WorkloadSelection{
			InstallationID: b.scope.InstallationID, ComponentID: b.ComponentID, TargetID: owner.Target.TargetID,
			Scope: statusevidence.Scope{Address: b.scope.Address, AssignmentGeneration: intent.Pair.Generation,
				SpecRevision: intent.Pair.Revision, ProtectedTargetsDigest: intent.Pair.Digest},
			InstanceIDs: []string{"pod-1", "pod-2", "pod-3"}[:ready],
		},
		ObservedAt: at,
	}
	input := effectreadback.NativeWorkloadSnapshotInput{
		WorkloadSelection: f.query.WorkloadSelection, SnapshotID: "native-snapshot", ClusterID: physical.ClusterID,
		NamespaceUID: physical.NamespaceUID, ResourceVersion: "list-1",
		MeasuredAt: at, ValidFrom: at.Add(-time.Millisecond), ValidThrough: at,
	}
	destinations := make([]statusevidence.Destination, 0, serving)
	for i, uid := range f.query.InstanceIDs {
		instance := statusevidence.Instance{
			InstanceID: uid, Generation: intent.Pair.Generation, Revision: intent.Pair.Revision,
			ImageDigest: testWorkloadDigest("a"), RuntimeImageDigest: testWorkloadDigest("b"), AppliedFingerprint: intent.Fingerprint,
			ProfileID: "native-profile", LaunchPlanDigest: testWorkloadDigest("c"), Ready: true, RuntimeImageVerified: true,
			Backend:  statusevidence.Backend{ClusterID: physical.ClusterID, NamespaceUID: physical.NamespaceUID, PodUID: uid},
			Bindings: []statusevidence.Binding{binding}, WorkloadUID: physical.DeploymentUID,
		}
		input.Instances = append(input.Instances, effectreadback.NativeWorkloadInstance{
			Instance: instance, PodResourceVersion: "pod-rv", NodeUID: "node-1",
			ContainerID: "containerd://container-" + uid, RuntimeStateVersion: "runtime-rv",
		})
		if i < serving {
			destinations = append(destinations, statusevidence.Destination{ID: "destination-" + uid,
				Accepting: true, Backend: instance.Backend, Instance: &instance})
		}
	}
	if changeFacts != nil {
		changeFacts(&input)
	}
	f.native, err = effectreadback.NewNativeWorkloadSnapshot(input)
	if err != nil {
		t.Fatal(err)
	}
	first := input.Instances[0]
	slot := effectreadback.WorkloadSnapshotSlot{ClusterID: input.ClusterID, NamespaceUID: input.NamespaceUID,
		DeploymentUID: first.WorkloadUID, Epoch: 3, ConfirmedAt: at.Add(time.Millisecond),
		Plan: effectreadback.WorkloadPlan{Scope: input.Scope, ComponentID: input.ComponentID,
			ClusterID: input.ClusterID, NamespaceUID: input.NamespaceUID, ProfileID: first.ProfileID,
			LaunchPlanDigest: first.LaunchPlanDigest, Bindings: first.Bindings}}
	for _, pod := range input.Instances {
		slot.Pods = append(slot.Pods, effectreadback.SlotPodIdentity{
			UID: pod.InstanceID, ResourceVersion: pod.PodResourceVersion, ContainerID: pod.ContainerID,
		})
	}
	f.bound, err = effectreadback.BindWorkloadSnapshotSlot(f.native, f.query, slot)
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "https://web.example.test/"
	f.observed = rolloutbridge.CoordinatedObservation{
		ObservedAt: at, Workload: rolloutsampler.Observation{
			SnapshotID: f.bound.SnapshotID,
			Selection:  routeledger.PoolSelection{ObservedAt: at, InstanceIDs: slices.Clone(f.query.InstanceIDs)},
		},
		Route: statusevidence.ReadEvidence{
			Kind: statusevidence.KindRoute, Result: statusevidence.Confirmed, SnapshotID: "edge-snapshot",
			Target:    store.FenceTarget{Kind: "routes", TargetID: b.RouteTargetID},
			ValidFrom: at.Add(-time.Second), ValidThrough: at, MeasuredAt: at, ReadAt: at,
			Route: &statusevidence.Route{
				RouteID: b.RouteID, RouteVersion: b.RouteVersion, ComponentID: b.ComponentID,
				Endpoint: endpoint, EdgeConfigVersion: "edge-2", Destinations: destinations,
				InstalledFence: &statusevidence.Fence{Generation: intent.Pair.Generation, Revision: intent.Pair.Revision},
				Probe: &statusevidence.Probe{ID: "https-probe", SnapshotID: "edge-snapshot", EdgeConfigVersion: "edge-2",
					Backend: destinations[0].Backend, TLSVerified: true, HTTPStatus: 204, StartedAt: at.Add(-time.Millisecond), CompletedAt: at},
			},
		},
	}
	f.profile = RoutedStatusProfile{Endpoint: endpoint, EvidenceTargetID: f.query.TargetID, Capture: f, Readback: f}
	if successor {
		f.enrollment.RoutedBootstrap.Successor = &RoutedSuccessor{
			TargetID: physical.TargetID, Sampler: f, SamplerBinding: testWorkloadDigest("b"),
		}
		f.profile.SuccessorReadback = f
		f.profile.Readback = statusSnapshotReaderFunc(func(context.Context, effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
			t.Fatal("accepting successor used the bootstrap readback")
			return nil, nil
		})
	} else {
		f.enrollment.RoutedBootstrap.Sampler = f
	}
	return f
}

func (f *routedStatusFixture) CaptureActive(context.Context, routeledger.ActiveQuery, string, string) (statusevidence.ReadEvidence, error) {
	return f.observed.Route, nil
}

func (f *routedStatusFixture) ObserveStatus(ctx context.Context, capture rolloutbridge.ActiveRouteCapturer,
	request rolloutbridge.CoordinatedSampleRequest) (rolloutbridge.CoordinatedObservation, error) {
	f.t.Helper()
	scope := f.query.Scope
	fence := request.Sampling.Fence
	if request.Scope.Address != scope.Address || request.Scope.InstallationID != f.query.InstallationID ||
		request.Scope.TargetID != f.settings.RouteTargetID || request.Scope.RouteID != f.settings.RouteID ||
		request.Scope.RouteVersion != f.settings.RouteVersion || request.WorkloadTargetID != f.slotTargetID ||
		request.ComponentID != f.query.ComponentID || request.Sampling.Replicas != 3 ||
		fence.Generation != scope.AssignmentGeneration || fence.Revision != scope.SpecRevision ||
		fence.TargetsDigest != scope.ProtectedTargetsDigest || fence.ControllerID != f.owners[1].scope.ControllerID ||
		!slices.Equal(request.Sampling.ProtectedTargets, targets(f.enrollment)) {
		f.t.Fatalf("routed request = %+v", request)
	}
	query := routeledger.ActiveQuery{Scope: request.Scope, Generation: fence.Generation, Revision: fence.Revision,
		TargetsDigest: fence.TargetsDigest, ComponentID: request.ComponentID}
	result := f.observed
	var err error
	result.Route, err = capture.CaptureActive(ctx, query, fence.ControllerID, "capture-request")
	return result, err
}

func (f *routedStatusFixture) ReadWorkloadSnapshot(_ context.Context, query effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
	f.t.Helper()
	if !query.ObservedAt.Equal(f.query.ObservedAt) || query.Scope != f.query.Scope ||
		query.InstallationID != f.query.InstallationID || query.TargetID != f.query.TargetID ||
		query.ComponentID != f.query.ComponentID || !slices.Equal(query.InstanceIDs, f.query.InstanceIDs) {
		f.t.Fatalf("workload query = %+v, want %+v", query, f.query)
	}
	f.snapshotReads++
	if f.afterSnapshotRead != nil {
		f.afterSnapshotRead()
	}
	return &f.bound, nil
}

type statusSnapshotReaderFunc func(context.Context, effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error)

func (f statusSnapshotReaderFunc) ReadWorkloadSnapshot(ctx context.Context, query effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
	return f(ctx, query)
}

func (f *routedStatusFixture) collect() (time.Time, *ioriv1.ComponentObservation, error) {
	f.t.Helper()
	return f.profile.collect(f.t.Context(), f.live, f.enrollment)
}
