//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"net/http"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestRoutedSuccessorProfileKeepsInitialBootstrap(t *testing.T) {
	f := newRoutedFixture(t)
	f.enrollment.RoutedBootstrap.Successor = &RoutedSuccessor{
		TargetID: f.slots[1].TargetID, Sampler: f, SamplerBinding: testWorkloadDigest("b"),
	}
	f.restart()
	f.poll(nil)
	if f.committedPhase() != publishedRoutedPool || f.slots[1].Epoch != 0 || f.sampleCalls != 1 || len(f.publishBodies) != 1 {
		t.Fatal("successor profile changed the exact first pool bootstrap")
	}
}

func TestRoutedSuccessorRecoversSameEditWhilePriorPoolServes(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.lose = "reserve-slot"
	f.poll(errTransportLost)
	before := f.entry()
	if before.Phase != reserveSuccessor || f.candidate().Edit.CommandID != before.Intent.edit(f.owners[1].scope.ControllerID).CommandID {
		t.Fatal("lost reservation reply did not leave the exact frozen edit")
	}

	// Drain completion may advance the edge while the accepting pool is unchanged.
	f.edge++
	f.lose = "execute"
	f.restart()
	f.poll(errTransportLost)
	f.unknown = true
	f.restart()
	f.poll(errWorkloadUnsettled)
	if f.executions != 1 || f.settlements != 0 || f.entry().Phase != executeSuccessor {
		t.Fatal("unresolved native outcome allowed effect replay or route settlement")
	}
	f.unknown, f.closeAfterRecovery = false, true
	f.restart()
	f.pollGateConflict("test-jobs read_open: HTTP 409")
	if f.entry().Phase != settleSuccessor || f.settlements != 0 {
		t.Fatal("read-only native recovery bypassed the complete open-gate readback")
	}
	f.owners[0].open = true
	f.lose = "settle-slot"
	f.restart()
	f.poll(errTransportLost)
	if f.entry().Phase != settleSuccessor || f.candidate().Result != routeledger.SlotApplied {
		t.Fatal("lost settlement reply left no independent terminal readback")
	}
	f.restart()
	f.pollQuietly()
	f.poll(errRoutedSample)
	after := f.entry()
	if after.Intent != before.Intent || after.Phase != settledSuccessor || after.Result != routeledger.SlotApplied ||
		f.preparations != 1 || f.reservations != 1 || f.executions != 1 || f.settlements != 1 || f.sampleCalls != 1 ||
		len(f.publishBodies) != 1 || f.pool != before.Intent.Serving.CommandID || !*f.slot().Accepting || *f.candidate().Accepting {
		t.Fatal("successor preparation replaced its original edit, repeated work, or changed the accepting pool")
	}
}

func TestRoutedSuccessorRejectsForeignSlotAndChangedAcceptingPool(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.candidate().DeploymentUID = "foreign-deployment"
	f.poll(errOwnerResponse)
	if f.preparations != 0 || f.reservations != 0 || f.executions != 0 {
		t.Fatal("a foreign Deployment UID reached standby preparation")
	}
	f.candidate().DeploymentUID = f.settings.Slots[1].DeploymentUID
	f.lose = "reserve-slot"
	f.poll(errTransportLost)
	frozen := f.entry().Intent
	f.pool = "other-publication"
	f.edge++
	f.restart()
	f.poll(errRoutedState)
	if f.entry().Intent != frozen || f.reservations != 1 || f.executions != 0 {
		t.Fatal("adopted a competing publication as the frozen serving pool")
	}
}

func TestRoutedSuccessorRejectsChangedSamplerPinsOnReplay(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.lose = "reserve-slot"
	f.poll(errTransportLost)
	f.enrollment.RoutedBootstrap.Successor.SamplerBinding = testWorkloadDigest("d")
	f.restart()
	f.poll(errRecoveryRequired)
	if f.executions != 0 || f.reservations != 1 || f.sampleCalls != 1 {
		t.Fatal("a changed sampler pin resumed a frozen successor edit")
	}
}

func TestRoutedSuccessorRechecksAcceptingPoolAfterNativeRecovery(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.replacePoolOnRecovery = true
	f.poll(errRoutedState)
	if f.entry().Phase != executeSuccessor || f.reservations != 1 || f.executions != 0 || f.settlements != 0 {
		t.Fatal("a workload write used stale route readback after recovering the reserved command")
	}
}

func TestRoutedSuccessorRejectsExternalActivationBeforeSettlingJournal(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.lose = "settle-slot"
	f.poll(errTransportLost)
	*f.slot().Accepting = false
	*f.candidate().Accepting = true
	f.pool = "external-publication"
	f.edge++
	f.restart()
	f.poll(errRoutedState)
	if f.entry().Phase != settleSuccessor || f.settlements != 1 || f.executions != 1 {
		t.Fatal("externally activated candidate bypassed unresolved successor journal")
	}
}

func TestRoutedSuccessorWaitsForAdmittedTrafficBeforeReusingSlot(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	b := f.candidate()
	b.Epoch = 1
	edit := *f.slot().Edit
	edit.CommandID = "previous-standby-command"
	b.Edit, b.Result, b.SettledAt, b.InFlight = &edit, routeledger.SlotApplied, f.slot().SettledAt, 1
	f.setRevision(3)
	f.poll(nil)
	if f.preparations != 0 || f.reservations != 0 {
		t.Fatal("standby mutation crossed admitted traffic")
	}
	b.InFlight = 0
	f.edge++
	f.pollQuietly()
	if entry := f.entry(); entry.Phase != settledSuccessor || entry.Intent.PreviousEpoch != 1 || b.Epoch != 2 || b.InFlight != 0 {
		t.Fatalf("drained slot did not advance from its exact durable epoch: %+v", entry)
	}
}

func TestRoutedSuccessorInheritsActivePoolWithNewAssignmentJournal(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.startFreshAssignment()
	f.poll(nil)
	entry := f.entry()
	if entry.Phase != settledSuccessor || entry.Intent.Pair.Generation != 2 || entry.Intent.Serving.Edit.Pair.Generation != 1 ||
		f.sampleCalls != 1 || f.dispatches != 1 || f.candidate().Epoch != 1 || f.edge != 2 {
		t.Fatal("new assignment tried first bootstrap over the inherited serving pool")
	}
}

func TestRoutedSuccessorPreparesBootstrapSlotWhenNewAssignmentInheritsB(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	standby := f.candidate()
	edit := *f.slot().Edit
	edit.CommandID = "persisted-successor-edit"
	standby.Epoch, standby.Edit, standby.Result, standby.SettledAt = 1, &edit, routeledger.SlotApplied, f.slot().SettledAt
	*f.slot().Accepting, *standby.Accepting = false, true
	f.pool, f.edge = "persisted-successor-pool", 3
	f.selectStandby(0)
	f.startFreshAssignment()
	f.poll(nil)
	entry := f.entry()
	if entry.Phase != settledSuccessor || entry.Intent.TargetID != f.slot().TargetID || entry.Intent.Serving.TargetID != standby.TargetID ||
		entry.Intent.PreviousEpoch != 1 || f.slot().Epoch != 2 || f.preparations != 1 || f.reservations != 1 || f.executions != 1 || f.settlements != 1 ||
		f.pool != "persisted-successor-pool" || !*standby.Accepting || *f.slot().Accepting {
		t.Fatalf("did not apply the exact inactive A slot while the inherited B pool serves: %+v", entry)
	}
}

func TestRoutedSuccessorDoesNotRestageTheCurrentAcceptingPair(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	standby := f.candidate()
	edit := *f.slot().Edit
	edit.CommandID, edit.Pair.Revision = "already-applied-b", 3
	standby.Epoch, standby.Edit, standby.Result, standby.SettledAt = 1, &edit, routeledger.SlotApplied, f.slot().SettledAt
	*f.slot().Accepting, *standby.Accepting = false, true
	f.pool, f.edge = "already-published-b", 3
	f.selectStandby(0)
	f.setRevision(3)
	f.poll(nil)
	f.restart()
	f.pollQuietly()
	if f.preparations != 0 || f.reservations != 0 || f.executions != 0 || f.settlements != 0 || f.slot().Epoch != 1 ||
		f.pool != "already-published-b" || !*standby.Accepting {
		t.Fatal("a current accepting pair authorized an unnecessary reverse edit")
	}
}

func TestRoutedSuccessorRequiresBothSamplerPins(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	for _, tt := range []struct {
		name  string
		clear func(*RoutedBootstrap)
	}{
		{"bootstrap sampler", func(profile *RoutedBootstrap) { profile.Sampler = nil }},
		{"second slot sampler", func(profile *RoutedBootstrap) { profile.Successor.Sampler = nil }},
		{"second slot pin", func(profile *RoutedBootstrap) { profile.Successor.SamplerBinding = "" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			enrollment := f.enrollment
			profile, successor := *enrollment.RoutedBootstrap, *enrollment.RoutedBootstrap.Successor
			profile.Successor, enrollment.RoutedBootstrap = &successor, &profile
			tt.clear(&profile)
			if _, err := New(f, f, f.journal, f.verifier, []Enrollment{enrollment}); err != errRoutedEnrollment {
				t.Fatalf("opened the rollout without its exact slot sampler pin: %v", err)
			}
		})
	}
}

func TestRoutedSuccessorJournalRequiresComplementaryInstalledSlots(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.lose = "reserve-slot"
	f.poll(errTransportLost)
	entry := *f.entry()
	installed, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	entry.Intent.TargetID, entry.Intent.Serving.TargetID = entry.Intent.Serving.TargetID, entry.Intent.TargetID
	if !entry.valid(installed) {
		t.Fatal("journal rejected a complementary reverse direction under the same pins")
	}
	entry.Intent.TargetID = entry.Intent.Serving.TargetID
	if entry.valid(installed) {
		t.Fatal("journal allowed the candidate to overlap the serving slot")
	}
	entry.Intent.TargetID = "uninstalled-workload"
	if entry.valid(installed) {
		t.Fatal("journal allowed a workload outside its installed pins")
	}
}

func TestRoutedSuccessorSettlesPriorEditAfterLostNativeReplyAndNewAssignment(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.lose = "execute"
	f.poll(errTransportLost)
	previous := *f.entry()
	if previous.Phase != executeSuccessor || !f.pendingEffect {
		t.Fatal("lost native reply did not leave an unresolved exact predecessor edit")
	}
	// The native owner can confirm the predecessor's terminal command when
	// closing the workload fence for the new assignment.
	f.pendingEffect = false
	spec := proto.CloneOf(f.live.Current)
	spec.Revision = 4
	f.setTarget(pendingMode, 2, 4)
	f.live.Current = spec
	f.restart()
	f.poll(nil)
	confirmed := *f.entry()
	standby := f.candidate()
	if confirmed != previous || f.owners[1].pair.Generation != 2 || f.owners[1].pair.Revision != 4 ||
		standby.Edit == nil || *standby.Edit != previous.Intent.edit(f.owners[1].scope.ControllerID) || standby.Result != routeledger.SlotApplied ||
		f.executions != 1 || f.reservations != 1 || f.preparations != 1 || f.settlements != 1 || f.pool != f.priorPool {
		t.Fatal("new fence did not settle the exact predecessor or repeated its native write")
	}
}

func TestRoutedSuccessorRetainsStoppedEditWithoutChangingPool(t *testing.T) {
	f := newRoutedSuccessorFixture(t)
	f.setRevision(3)
	f.stopEffect = true
	f.poll(errWorkloadStopped)
	f.restart()
	f.poll(errWorkloadStopped)
	entry := f.entry()
	if entry.Phase != settledSuccessor || entry.Result != routeledger.SlotStopped || f.candidate().Result != routeledger.SlotStopped ||
		f.executions != 1 || f.settlements != 1 || f.pool != f.priorPool || !*f.slot().Accepting || *f.candidate().Accepting {
		t.Fatal("stopped Deployment retried its effect or changed the original serving pool")
	}
}

type routedSuccessorFixture struct {
	*routedFixture
	candidateIndex                            int
	priorPool                                 string
	pendingEffect, unknown, stopEffect        bool
	closeAfterRecovery, replacePoolOnRecovery bool
	preparations, reservations, executions    int
	settlements                               int
	lastExecution                             string
}

func newRoutedSuccessorFixture(t *testing.T) *routedSuccessorFixture {
	t.Helper()
	return attachRoutedSuccessorFixture(newRoutedFixture(t))
}

func attachRoutedSuccessorFixture(boot *routedFixture) *routedSuccessorFixture {
	boot.t.Helper()
	boot.poll(nil)
	f := &routedSuccessorFixture{routedFixture: boot, priorPool: boot.pool, candidateIndex: 1}
	boot.enrollment.RoutedBootstrap.Successor = &RoutedSuccessor{
		TargetID: f.candidate().TargetID, Sampler: f, SamplerBinding: testWorkloadDigest("b"),
	}
	boot.enrollment.Owners[1].Transport = ordinaryOwnerTransportFunc(f.routeControl)
	for position := range boot.slots {
		boot.enrollment.Owners[2+position].Transport = ordinaryOwnerTransportFunc(func(ctx context.Context, raw []byte) ([]byte, int, error) {
			return f.workloadControl(ctx, raw, position)
		})
	}
	boot.restart()
	return f
}

func (f *routedSuccessorFixture) Sample(context.Context, routeledger.Scope, string, rolloutsampler.Request) (rolloutsampler.Observation, error) {
	return rolloutsampler.Observation{}, rolloutsampler.ErrUnavailable
}

func (f *routedSuccessorFixture) setRevision(revision int64) {
	f.live.Target.Revision = proto.Int64(revision)
	f.live.Current.Revision = revision
}

func (f *routedSuccessorFixture) startFreshAssignment() {
	f.t.Helper()
	f.directory = f.t.TempDir()
	if err := os.Chmod(f.directory, 0700); err != nil {
		f.t.Fatal(err)
	}
	spec := proto.CloneOf(f.live.Current)
	f.setTarget(pendingMode, 2, spec.Revision)
	f.live.Current = spec
	for i, owner := range f.owners {
		owner.scope.ControllerID = "controller-2"
		f.enrollment.Owners[i].Scope = owner.scope
	}
	f.restart()
}

func (f *routedSuccessorFixture) candidate() *rolloutSlot { return &f.slots[f.candidateIndex] }

func (f *routedSuccessorFixture) serving() *rolloutSlot { return &f.slots[1-f.candidateIndex] }

func (f *routedSuccessorFixture) selectStandby(position int) {
	f.candidateIndex, f.priorPool = position, f.pool
}

func (f *routedSuccessorFixture) entry() *routedSuccessorEntry {
	f.t.Helper()
	b, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil {
		f.t.Fatal(err)
	}
	entry, err := f.journal.loadRoutedSuccessor(b)
	if err != nil || entry == nil {
		f.t.Fatalf("cannot read durable successor edit: %v", err)
	}
	return entry
}

func (f *routedSuccessorFixture) routeControl(ctx context.Context, raw []byte) ([]byte, int, error) {
	f.t.Helper()
	owner := f.owners[1]
	request := f.request(raw, owner)
	if request.Action == "read-open" {
		if !owner.open || request.Pair == nil || *request.Pair != owner.pair {
			return nil, http.StatusConflict, nil
		}
		response, err := ownercontrol.Wrap(owner.scope, map[string]any{"version": 1, "action": request.Action,
			"gate": gate{Pair: owner.pair, Open: &owner.open, EdgeVersion: f.edge}})
		return response, http.StatusOK, err
	}
	if request.Action == "publish-pool" || request.Action == "enable-rollout-checked" {
		f.t.Fatalf("successor changed routes through %s", request.Action)
	}
	if request.Action != "reserve-slot" && request.Action != "settle-slot" {
		return f.routedFixture.routeControl(ctx, raw)
	}
	f.assertPriorPool()
	b := f.candidate()
	entry := f.entry()
	edit := entry.Intent.edit(owner.scope.ControllerID)
	priorSettlement := request.Action == "settle-slot" && request.Pair != nil && request.Pair.advances(edit.Pair)
	if request.Pair == nil || *request.Pair != owner.pair || (*request.Pair != edit.Pair && !priorSettlement) ||
		request.TargetID != b.TargetID || request.CommandID != edit.CommandID || request.ChangeDigest != edit.ChangeDigest {
		f.t.Fatalf("route write did not carry the exact successor slot, phase or fence: %+v", request)
	}
	reply := map[string]any{"version": 1, "action": request.Action}
	switch request.Action {
	case "reserve-slot":
		if request.PreviousEpoch == nil || *request.PreviousEpoch != b.Epoch || entry.Phase != reserveSuccessor {
			f.t.Fatalf("reserve did not use the frozen predecessor epoch: %+v", request)
		}
		f.reservations++
		b.Epoch++
		b.Edit, b.Result, b.SettledAt = &edit, "", ""
		reply["slot"] = b.routedSlot
	case "settle-slot":
		wantPhase := settleSuccessor
		if priorSettlement {
			wantPhase = executeSuccessor
		}
		if b.Edit == nil || *b.Edit != edit || request.Epoch != b.Epoch || entry.Phase != wantPhase ||
			f.lastExecution != edit.CommandID || f.pendingEffect {
			f.t.Fatalf("settle lacked precise native terminal evidence: %+v", request)
		}
		f.settlements++
		b.Result = routeledger.SlotApplied
		if f.stopEffect {
			b.Result = routeledger.SlotStopped
		}
		b.SettledAt = f.owners[2+f.candidateIndex].now().UTC().Format(ownerTimeLayout)
	}
	if f.lost(request.Action) {
		return nil, 0, errTransportLost
	}
	response, err := ownercontrol.Wrap(owner.scope, reply)
	return response, http.StatusOK, err
}

func (f *routedSuccessorFixture) workloadControl(ctx context.Context, raw []byte, position int) ([]byte, int, error) {
	f.t.Helper()
	owner := f.owners[2+position]
	request := f.request(raw, owner)
	if request.Action == "measure" && f.pendingEffect && position == f.candidateIndex {
		return nil, http.StatusServiceUnavailable, nil
	}
	if request.Action != "preview" && request.Action != "execute" && request.Action != "recover" {
		return owner.PostStatus(ctx, raw)
	}
	f.assertPriorPool()
	if position != f.candidateIndex || request.Pair == nil || *request.Pair != owner.pair || request.ComponentID != f.settings.ComponentID {
		f.t.Fatalf("wrong standby workload component or fence: %+v", request)
	}
	reply := map[string]any{"version": 1, "action": request.Action, "componentId": request.ComponentID, "pair": request.Pair}
	if request.Action == "preview" {
		f.preparations++
		reply["changeDigest"] = testWorkloadDigest("d")
	} else {
		edit := f.candidate().Edit
		if edit == nil || request.CommandID != edit.CommandID || request.ChangeDigest != edit.ChangeDigest ||
			f.entry().Phase != executeSuccessor || f.candidate().Result != "" {
			f.t.Fatalf("standby effect request escaped its pending slot: %+v", request)
		}
		receipt := workloadReceipt{ID: request.CommandID, ChangeDigest: request.ChangeDigest, State: workloadfence.Committed}
		if f.stopEffect {
			receipt.State = workloadfence.Stopped
		}
		if request.Action == "execute" {
			f.executions++
			f.lastExecution = request.CommandID
			if f.lost(request.Action) {
				f.pendingEffect = true
				return nil, 0, errTransportLost
			}
			reply["command"] = receipt
		} else {
			if f.unknown {
				return nil, 0, errWorkloadUnsettled
			}
			f.pendingEffect = false
			recovery := workloadRecovery{Found: f.lastExecution == request.CommandID}
			if f.replacePoolOnRecovery {
				f.pool = "competitor-after-recovery"
				f.edge++
			}
			if recovery.Found {
				recovery.Command = &receipt
				if f.closeAfterRecovery {
					f.owners[0].open = false
				}
			}
			reply["recovery"] = recovery
		}
	}
	response, err := ownercontrol.Wrap(owner.scope, reply)
	return response, http.StatusOK, err
}

func (f *routedSuccessorFixture) assertPriorPool() {
	f.t.Helper()
	if f.pool != f.priorPool || !*f.serving().Accepting || *f.candidate().Accepting || f.candidate().InFlight != 0 {
		f.t.Fatal("standby preparation overlapped an accepting, draining, or replaced pool")
	}
}

func (f *routedSuccessorFixture) lost(action string) bool {
	if f.lose != action {
		return false
	}
	f.lose = ""
	return true
}
