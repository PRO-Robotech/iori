//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRoutedBootstrapConfirmsFirstPoolAfterLostReplies(t *testing.T) {
	f := newRoutedFixture(t)
	for _, action := range []string{"enable-rollout-checked", "reserve-slot", "execute"} {
		f.lose = action
		f.restart()
		f.poll(errTransportLost)
	}
	if f.dispatches != 1 || !f.pending || f.slot().Edit == nil || f.slot().Result != "" {
		t.Fatal("execute did not leave one exact pending native command")
	}
	f.nativeUnknown = true
	f.restart()
	f.poll(errWorkloadUnsettled)
	if f.dispatches != 1 || !f.pending || f.sampleCalls != 0 || f.slot().Result != "" {
		t.Fatal("unknown native outcome reached a write, settlement or sampling")
	}
	f.nativeUnknown = false
	f.closeAfterRecover = true
	f.restart()
	f.pollGateConflict("test-jobs read_open: HTTP 409")
	if f.pending || f.dispatches != 1 || f.sampleCalls != 0 || f.slot().Result != "" {
		t.Fatal("successful recovery bypassed the full owner gate readback")
	}
	f.owners[0].open = true
	f.lose = "settle-slot"
	f.restart()
	f.poll(errTransportLost)
	if f.slot().Result != routeledger.SlotApplied || f.sampleCalls != 0 {
		t.Fatal("settlement did not reach the independent owner, or sampled before readback")
	}
	f.lose = "publish-pool"
	f.restart()
	f.poll(errTransportLost)
	if f.pool == "" || f.edge != 2 || f.sampleCalls != 1 || len(f.publishBodies) != 1 {
		t.Fatal("publish did not reach the authoritative route owner exactly once")
	}
	f.restart()
	f.pollQuietly()
	if f.committedPhase() != publishedRoutedPool || f.dispatches != 1 || f.previews != 1 ||
		f.sampleCalls != 1 || len(f.publishBodies) != 1 || len(f.resolveBodies) != 1 || len(f.reports) != 1 {
		t.Fatal("restart repeated an already confirmed effect or failed to confirm the pool")
	}
}

func TestRoutedBootstrapNeverReplacesAnAttemptedExpiredSample(t *testing.T) {
	f := newRoutedFixture(t)
	f.skipPublish = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	f.restart()
	f.controller.now = func() time.Time { return time.Now().Add(time.Minute) }
	f.poll(errRoutedPoolUnknown)
	if f.sampleCalls != 1 || len(f.publishBodies) != 1 || len(f.resolveBodies) != 1 ||
		f.committedPhase() != attemptedRoutedPool || f.dispatches != 1 || f.pool != "" {
		t.Fatal("an ambiguous expired attempt did not preserve all exact publication fields")
	}
}

func TestRoutedBootstrapResamplesOnlyAfterDurableExpiredResolution(t *testing.T) {
	f := newRoutedFixture(t)
	f.sampleTime = time.Now().UTC().Truncate(time.Millisecond).Add(-time.Minute)
	f.controller.now = func() time.Time { return f.sampleTime }
	for _, owner := range f.owners {
		owner.now = f.controller.now
		owner.ready = f.sampleTime.Add(-time.Second)
	}
	f.skipPublish, f.lose = true, "publish-pool"
	f.poll(errTransportLost)
	f.restart()
	f.sealExpired, f.lose = true, "resolve-publish-pool"
	f.poll(errTransportLost)
	if f.sampleCalls != 1 || f.committedPhase() != attemptedRoutedPool {
		t.Fatal("an unconfirmed durable route resolution replaced the frozen attempt")
	}
	f.restart()
	f.pollQuietly()
	if f.sampleCalls != 1 || f.committedPhase() != sampleRoutedSlot || len(f.resolveBodies) != 2 ||
		!bytes.Equal(f.resolveBodies[0], f.resolveBodies[1]) {
		t.Fatal("resolution did not retry the exact frozen packet and fsync before sampling")
	}
	f.restart()
	f.sampleTime = time.Time{}
	f.skipPublish = false
	f.pollQuietly()
	if f.committedPhase() != publishedRoutedPool || f.sampleCalls != 2 || f.dispatches != 1 ||
		len(f.publishBodies) != 2 || bytes.Equal(f.publishBodies[0], f.publishBodies[1]) || f.pool == f.sealedID {
		t.Fatal("restart did not publish a new exact sample while retaining the applied workload")
	}
}

func TestRoutedBootstrapWaitsForAllReadyAndRejectsForeignSlot(t *testing.T) {
	f := newRoutedFixture(t)
	f.observedIDs = []string{"pod-1"}
	f.poll(errRoutedSample)
	if len(f.publishBodies) != 0 || f.committedPhase() != sampleRoutedSlot {
		t.Fatal("a partial Ready set reached the route owner")
	}
	f.restart()
	f.observedIDs = []string{"pod-1", "pod-2"}
	f.slots[1].DeploymentUID = "replacement-deployment"
	f.poll(errOwnerResponse)
	if f.sampleCalls != 1 || len(f.publishBodies) != 0 {
		t.Fatal("routed publication ignored the installed standby Deployment UID")
	}
	f.restart()
	f.slots[1].DeploymentUID = "deployment-b"
	f.pollQuietly()
	if f.sampleCalls != 2 || f.dispatches != 1 || f.committedPhase() != publishedRoutedPool {
		t.Fatal("valid full observation did not publish from the already applied slot")
	}
}

func TestRoutedBootstrapRejectsACompetingPoolAfterRestart(t *testing.T) {
	f := newRoutedFixture(t)
	f.skipPublish = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	f.edge, f.pool = 2, "foreign-pool-command"
	*f.slot().Accepting = true
	f.restart()
	f.poll(errRoutedState)
	if f.committedPhase() != attemptedRoutedPool || len(f.publishBodies) != 1 || f.sampleCalls != 1 {
		t.Fatal("a competing pool replaced or confirmed the controller's exact frozen attempt")
	}
}

func TestRoutedBootstrapJournalBindsTheInstalledSampler(t *testing.T) {
	f := newRoutedFixture(t)
	f.skipPublish = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	f.enrollment.RoutedBootstrap.SamplerBinding = testWorkloadDigest("b")
	f.restart()
	f.poll(errRecoveryRequired)
	if len(f.publishBodies) != 1 || f.sampleCalls != 1 || f.dispatches != 1 {
		t.Fatal("reopening with a different sampler pin replayed or replaced a frozen effect")
	}
}

func TestRoutedBootstrapRequiresTheExactPoolReceiptDuringReplay(t *testing.T) {
	f := newRoutedFixture(t)
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	f.restart()
	f.skipPublish = true
	f.poll(errRoutedPoolUnknown)
	if f.committedPhase() != attemptedRoutedPool || len(f.publishBodies) != 1 || len(f.resolveBodies) != 1 {
		t.Fatal("the pool ID alone confirmed a publication with an incompatible receipt")
	}
}

func TestRoutedBootstrapRecoversOriginalReceiptAfterEdgeAdvance(t *testing.T) {
	f := newRoutedFixture(t)
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	f.edge++
	f.restart()
	f.pollQuietly()
	if f.committedPhase() != publishedRoutedPool || len(f.publishBodies) != 1 ||
		len(f.resolveBodies) != 1 || f.sampleCalls != 1 || f.dispatches != 1 {
		t.Fatal("a newer live edge prevented exact receipt recovery or repeated an effect")
	}
}

func TestRoutedBootstrapSeparatesItsReceiptFromTheLiveSuccessor(t *testing.T) {
	f := newRoutedFixture(t)
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	original := f.pool
	f.pool, f.edge = "successor-pool-command", 3
	*f.slot().Accepting = false
	standby := &f.slots[1]
	standby.Epoch = 1
	standby.Edit = &routedSlotEdit{Pair: f.slot().Edit.Pair, ControllerID: f.slot().Edit.ControllerID,
		CommandID: "successor-workload-command", ChangeDigest: testWorkloadDigest("d")}
	standby.Result, standby.SettledAt = routeledger.SlotApplied, f.slot().SettledAt
	*standby.Accepting = true

	// A trusted live successor alone does not prove the original attempt.
	f.skipPublish = true
	f.restart()
	f.poll(errRoutedPoolUnknown)
	if f.committedPhase() != attemptedRoutedPool || len(f.resolveBodies) != 1 {
		t.Fatal("adopted the successor as the original receipt")
	}
	f.skipPublish = false
	f.restart()
	f.pollQuietly()
	b, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := f.journal.readRouted(b)
	if err != nil || entry == nil || entry.Phase != publishedRoutedPool || entry.Pool.CommandID != original ||
		f.pool == original || len(f.publishBodies) != 1 || len(f.resolveBodies) != 2 ||
		f.sampleCalls != 1 || f.dispatches != 1 {
		t.Fatalf("recovery replaced the original operation or the current pool: %+v (%v)", entry, err)
	}
	f.restart()
	f.pollQuietly()
	if len(f.publishBodies) != 1 || len(f.resolveBodies) != 2 {
		t.Fatal("confirmed bootstrap tried to republish over the successor")
	}
}

func TestRoutedBootstrapReadsInheritedPoolAfterRevisionAdvances(t *testing.T) {
	f := newRoutedFixture(t)
	f.poll(nil)
	before := f.pool
	f.live.Target.Revision = proto.Int64(3)
	f.live.Current.Revision = 3
	f.restart()
	f.poll(nil)
	if f.pool != before || len(f.publishBodies) != 1 || f.sampleCalls != 1 || f.dispatches != 1 ||
		f.owners[1].pair.Revision != 3 || f.slot().Edit.Pair.Revision != 2 {
		t.Fatal("a new revision reset the original bootstrap or restaged the serving slot")
	}
	f.slot().Edit.ControllerID = "different-controller"
	f.restart()
	f.poll(errOwnerResponse)
}

func TestRoutedBootstrapChecksBothPhysicalPinsBeforeEnabling(t *testing.T) {
	f := newRoutedFixture(t)
	f.slots[1].DeploymentUID = "miswired-standby"
	f.pollGateConflict("test-routes enable-rollout-checked: HTTP 409")
	if f.registered || f.slot().Epoch != 0 || f.previews != 0 || f.dispatches != 0 || f.sampleCalls != 0 || len(f.publishBodies) != 0 {
		t.Fatal("a miswired route owner received an unguarded registration or later effect")
	}
	f.slots[1].DeploymentUID = f.settings.Slots[1].DeploymentUID
	f.restart()
	f.pollQuietly()
	if !f.registered || f.committedPhase() != publishedRoutedPool {
		t.Fatal("guarded registration did not recover with the exact pins")
	}
}

type routedFixture struct {
	*fixture
	settings          RoutedBootstrapSettings
	slots             []rolloutSlot
	edge              int64
	pool              string
	appliedPool       string
	registered        bool
	lose              string
	pending           bool
	nativeUnknown     bool
	closeAfterRecover bool
	skipPublish       bool
	sealExpired       bool
	sealedID          string
	sampleTime        time.Time
	previews          int
	dispatches        int
	sampleCalls       int
	observedIDs       []string
	observation       rolloutsampler.Observation
	publishBodies     [][]byte
	resolveBodies     [][]byte
}

func newRoutedFixture(t *testing.T) *routedFixture {
	t.Helper()
	f := newFixture(t, store.FenceTarget{Kind: "workloads", TargetID: "test-workloads-next"})
	settings := RoutedBootstrapSettings{ComponentID: "routed", RouteTargetID: f.owners[1].target.TargetID,
		RouteID: "public-route", RouteVersion: "v1", BootstrapTargetID: f.owners[2].target.TargetID,
		Slots: []RoutedBootstrapSlot{
			{TargetID: f.owners[2].target.TargetID, ClusterID: "cluster", NamespaceUID: "account-namespace", DeploymentUID: "deployment-a"},
			{TargetID: f.owners[3].target.TargetID, ClusterID: "cluster", NamespaceUID: "account-namespace", DeploymentUID: "deployment-b"},
		}}
	routed := &routedFixture{fixture: f, settings: settings, edge: 1, observedIDs: []string{"pod-1", "pod-2"}}
	for _, physical := range settings.Slots {
		routed.slots = append(routed.slots, rolloutSlot{routedSlot: routedSlot{RoutedBootstrapSlot: physical}, Accepting: new(bool)})
	}
	image := "registry.example/workload@sha256:" + strings.Repeat("a", 64)
	declaration := ordinaryWorkloadFixture{t: t, target: f.live}
	declaration.setDeclaration(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: "routed", Kind: "web", Image: image, Replicas: proto.Int32(2),
			Route: &ioriv1.ExternalRef{Id: settings.RouteID, Version: settings.RouteVersion}, ContainerPort: proto.Int32(8080),
			ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080}},
	}})
	f.enrollment.RoutedBootstrap = &RoutedBootstrap{RoutedBootstrapSettings: settings, Sampler: routed, SamplerBinding: testWorkloadDigest("a")}
	f.enrollment.Owners[1].Transport = ordinaryOwnerTransportFunc(routed.routeControl)
	f.enrollment.Owners[2].Transport = ordinaryOwnerTransportFunc(routed.workloadControl)
	f.restart()
	return routed
}

func (f *routedFixture) slot() *rolloutSlot { return &f.slots[0] }

func (f *routedFixture) pollQuietly() {
	f.t.Helper()
	f.controller.Poll(f.t.Context(), func(event Event) { f.t.Fatalf("unexpected poll event %+v", event) })
}

func (f *routedFixture) committedPhase() routedPhase {
	f.t.Helper()
	b, intent, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil {
		f.t.Fatal(err)
	}
	entry, err := f.journal.loadRouted(b, intent)
	if err != nil || entry == nil {
		f.t.Fatalf("cannot read durable routed state %v", err)
	}
	return entry.Phase
}

func (f *routedFixture) routeControl(ctx context.Context, raw []byte) ([]byte, int, error) {
	f.t.Helper()
	owner := f.owners[1]
	request := f.request(raw, owner)
	reply := map[string]any{"version": 1, "action": request.Action}
	switch request.Action {
	case "enable-rollout-checked":
		for _, enrolled := range f.owners {
			if !enrolled.open {
				f.t.Fatal("enabled the route before the full gate vector was open")
			}
		}
		if request.RouteID != f.settings.RouteID || request.RouteVersion != f.settings.RouteVersion || len(request.Slots) != 2 ||
			request.Slots[0] != f.slots[0].RoutedBootstrapSlot || request.Slots[1] != f.slots[1].RoutedBootstrapSlot {
			return nil, http.StatusConflict, nil
		}
		f.registered = true
	case "read-rollout":
		if !f.registered || !owner.open {
			return nil, http.StatusConflict, nil
		}
		reply["gate"] = gate{Pair: owner.pair, Open: &owner.open, EdgeVersion: f.edge}
		reply["rollout"] = routeRollout{PoolCommandID: f.pool, Slots: f.slots}
	case "reserve-slot":
		if f.committedPhase() != reserveRoutedSlot || request.PreviousEpoch == nil || *request.PreviousEpoch != 0 ||
			request.TargetID != f.settings.BootstrapTargetID || !f.slot().virgin() || request.ChangeDigest != testWorkloadDigest("c") {
			f.t.Fatalf("reserve without a frozen exact intent: %+v", request)
		}
		f.slot().Epoch = 1
		f.slot().Edit = &routedSlotEdit{Pair: *request.Pair, ControllerID: owner.scope.ControllerID,
			CommandID: request.CommandID, ChangeDigest: request.ChangeDigest}
		reply["slot"] = f.slot().routedSlot
	case "settle-slot":
		if f.committedPhase() != settleRoutedSlot || request.Epoch != 1 || !f.exactSlotRequest(request) || f.pending || f.dispatches != 1 {
			f.t.Fatalf("settle without authoritative workload confirmation: %+v", request)
		}
		f.slot().Result = routeledger.SlotApplied
		f.slot().SettledAt = f.owners[2].now().UTC().Format(ownerTimeLayout)
	case "read-slot":
		if request.TargetID != f.settings.BootstrapTargetID {
			f.t.Fatalf("read the incorrect physical slot: %+v", request)
		}
		reply["slot"] = f.slot().routedSlot
	case "publish-pool":
		f.publishBodies = append(f.publishBodies, bytes.Clone(raw))
		if f.committedPhase() != attemptedRoutedPool || f.slot().Result != routeledger.SlotApplied ||
			request.ExpectedEdge != 1 || !slices.Equal(request.InstanceIDs, f.observation.Selection.InstanceIDs) ||
			request.ObservedAt != f.observation.Selection.ObservedAt.Format(ownerTimeLayout) || request.CommandID == f.slot().Edit.CommandID {
			f.t.Fatalf("publish without the exact full observation or its durable intent: %+v", request)
		}
		if !f.skipPublish {
			f.pool, f.edge = request.CommandID, 2
			f.appliedPool = request.CommandID
			*f.slot().Accepting = true
		}
		if f.lose == "" && f.skipPublish {
			return nil, http.StatusConflict, nil
		}
		reply["edgeVersion"] = "2"
	case "resolve-publish-pool":
		f.resolveBodies = append(f.resolveBodies, bytes.Clone(raw))
		if len(f.publishBodies) != 1 || f.committedPhase() != attemptedRoutedPool || !digestPattern.MatchString(request.IntentDigest) {
			f.t.Fatal("resolution did not carry its durable original command")
		}
		original := f.request(f.publishBodies[0], owner)
		original.Action, original.IntentDigest = request.Action, request.IntentDigest
		if !reflect.DeepEqual(original, request) {
			f.t.Fatalf("resolution changed its original packet: %+v", request)
		}
		resolution := routedPoolResolution{CommandID: request.CommandID, IntentDigest: request.IntentDigest}
		if f.appliedPool == request.CommandID && !f.skipPublish {
			resolution.State, resolution.EdgeVersion = routeledger.PoolApplied, 2
		} else if f.sealExpired {
			f.sealedID = request.CommandID
			resolution.State = routeledger.PoolExpiredUnapplied
			resolution.ExpiredAt = f.observation.Selection.ObservedAt.Add(routeledger.PoolObservationLifetime).Format(ownerTimeLayout)
		} else {
			return nil, http.StatusConflict, nil
		}
		reply["resolution"] = resolution
	default:
		return owner.PostStatus(ctx, raw)
	}
	if f.lose == request.Action {
		f.lose = ""
		return nil, 0, errTransportLost
	}
	response, err := ownercontrol.Wrap(owner.scope, reply)
	return response, http.StatusOK, err
}

func (f *routedFixture) workloadControl(ctx context.Context, raw []byte) ([]byte, int, error) {
	f.t.Helper()
	owner := f.owners[2]
	request := f.request(raw, owner)
	reply := map[string]any{"version": 1, "action": request.Action, "componentId": request.ComponentID, "pair": request.Pair}
	if request.Action == "measure" && f.pending {
		return nil, http.StatusServiceUnavailable, nil
	}
	switch request.Action {
	case "preview":
		if !f.slot().virgin() || *f.slot().Accepting || f.slot().InFlight != 0 {
			f.t.Fatal("preview on a non-virgin or accepting slot")
		}
		f.previews++
		reply["changeDigest"] = testWorkloadDigest("c")
	case "execute", "recover":
		if !f.exactSlotRequest(request) || f.committedPhase() != executeRoutedWorkload || f.slot().Result != "" {
			f.t.Fatalf("workload called without the exact pending slot: %+v", request)
		}
		command := workloadReceipt{ID: request.CommandID, ChangeDigest: request.ChangeDigest, State: workloadfence.Committed}
		if request.Action == "execute" {
			f.dispatches++
			reply["command"] = command
			if f.lose == "execute" {
				f.lose = ""
				f.pending = true
				return nil, 0, errTransportLost
			}
		} else {
			if f.nativeUnknown {
				return nil, 0, errWorkloadUnsettled
			}
			f.pending = false
			recovery := workloadRecovery{Found: f.dispatches != 0}
			if recovery.Found {
				recovery.Command = &command
				if f.closeAfterRecover {
					f.owners[0].open = false
				}
			}
			reply["recovery"] = recovery
		}
	default:
		return owner.PostStatus(ctx, raw)
	}
	if request.ComponentID != f.settings.ComponentID {
		f.t.Fatal("incorrect component on the physical workload endpoint")
	}
	response, err := ownercontrol.Wrap(owner.scope, reply)
	return response, http.StatusOK, err
}

func (f *routedFixture) request(raw []byte, owner *fakeOwner) ownerRequest {
	f.t.Helper()
	payload, err := ownercontrol.Unwrap(raw, owner.scope)
	var r ownerRequest
	if err != nil || json.Unmarshal(payload, &r) != nil || r.Version != 1 {
		f.t.Fatalf("invalid scoped owner request: %v", err)
	}
	return r
}

func (f *routedFixture) exactSlotRequest(r ownerRequest) bool {
	e := f.slot().Edit
	return e != nil && r.Pair != nil && e.Pair == *r.Pair && e.CommandID == r.CommandID && e.ChangeDigest == r.ChangeDigest
}

func (f *routedFixture) Sample(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	f.t.Helper()
	b, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	e := f.slot().Edit
	if err != nil || b.scope != scope || target != f.settings.BootstrapTargetID || request.Replicas != 2 ||
		!slices.Equal(request.ProtectedTargets, targets(f.enrollment)) || e == nil || f.slot().Result != routeledger.SlotApplied ||
		request.Fence != (routeledger.Fence{Generation: e.Pair.Generation, Revision: e.Pair.Revision,
			ControllerID: e.ControllerID, TargetsDigest: e.Pair.Digest}) {
		return rolloutsampler.Observation{}, errors.New("sample escaped the exact confirmed slot scope")
	}
	f.sampleCalls++
	at := f.sampleTime
	if at.IsZero() {
		at = time.Now().UTC().Truncate(time.Millisecond)
	}
	f.observation = rolloutsampler.Observation{SnapshotID: "independent-snapshot",
		Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: f.observedIDs}}
	return f.observation, nil
}
