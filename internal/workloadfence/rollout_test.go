// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRoutedWorkloadCommandAdmission(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	ctx := t.Context()
	head := f.journal.head.Sequence

	f.permitErr = routeledger.ErrStale
	if _, err := f.owner.Execute(ctx, f.request); !errors.Is(err, ErrDenied) {
		t.Fatalf("execute without a pending slot edit: %v", err)
	}
	f.permitErr = nil
	f.permitEdit.Slot.DeploymentUID = "other-deployment"
	if _, err := f.owner.Execute(ctx, f.request); !errors.Is(err, ErrDenied) {
		t.Fatalf("execute with another Deployment's slot edit: %v", err)
	}
	f.permitEdit = f.edit
	f.permitEdit.Change.ChangeDigest = "sha256:" + strings.Repeat("b", 64)
	if _, err := f.owner.Execute(ctx, f.request); !errors.Is(err, ErrDenied) {
		t.Fatalf("execute with another change's slot edit: %v", err)
	}
	if f.journal.head.Sequence != head || f.backend.workloadAttempts != 0 {
		t.Fatalf("rejected edit changed the journal or dispatched a PATCH")
	}

	legacy, err := NewOwner(f.owner.key, f.owner.object, f.journal, f.backend, f.authority, f.owner.proofs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Execute(ctx, f.request); !errors.Is(err, ErrDenied) || f.backend.workloadAttempts != 0 {
		t.Fatalf("legacy owner wrote a guarded Deployment: %v", err)
	}

	f.permitEdit = f.edit
	f.backend.loseResponse = true
	committed, err := f.owner.Execute(ctx, f.request)
	binding := RouteReservation{Scope: f.scope, Edit: f.edit}
	if err != nil || committed.State != Committed || committed.Rollout == nil || *committed.Rollout != binding ||
		!sameJournalCommand(&committed, f.journal.commands[f.request.ID]) || f.backend.workloadAttempts != 1 {
		t.Fatalf("lost PATCH response did not resolve the exact routed command: state=%s, err=%v", committed.State, err)
	}

	reads, loads := f.permitReads, f.authority.loads
	f.permitErr = routeledger.ErrUnavailable
	replayed, err := f.owner.Execute(ctx, f.request)
	if err != nil || !sameJournalCommand(&committed, &replayed) ||
		f.backend.workloadAttempts != 1 || f.permitReads != reads || f.authority.loads != loads {
		t.Fatalf("terminal replay contacted a write or render dependency: state=%s, err=%v", replayed.State, err)
	}
	committedSequence := f.journal.head.Sequence
	if outcome, err := f.owner.RecoverExisting(ctx, f.request); err != nil || !sameJournalCommand(&committed, outcome) ||
		f.backend.workloadAttempts != 1 || f.journal.head.Sequence != committedSequence || f.permitReads != reads {
		t.Fatalf("routed recovery did not read the existing terminal receipt: %+v, %v", outcome, err)
	}

	f.authority.deny = true
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); err != nil || result != routeledger.SlotApplied {
		t.Fatalf("independent terminal read: %q, %v", result, err)
	}
	wrongEpoch := f.edit
	wrongEpoch.Epoch++
	wrongEpoch.Change.PreviousEpoch++
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, wrongEpoch); !errors.Is(err, ErrConflict) || result != "" {
		t.Fatalf("another epoch reused the terminal command: %q, %v", result, err)
	}
	wrongScope := f.scope
	wrongScope.RouteVersion = "other-version"
	if result, err := f.owner.ConfirmSlotSettlement(ctx, wrongScope, f.edit); !errors.Is(err, ErrDenied) || result != "" {
		t.Fatalf("another route reused the terminal command: %q, %v", result, err)
	}
}

func TestRoutedWorkloadRecoveryRequiresExactPendingRouteReservation(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	ctx := t.Context()
	interrupted := *f.owner
	interrupted.journal = testSettlementJournal{Journal: f.journal}
	f.backend.loseResponse = true
	if _, err := interrupted.Execute(ctx, f.request); !errors.Is(err, ErrUnavailable) || f.backend.workloadAttempts != 1 {
		t.Fatalf("expected one native PATCH and an interrupted settlement: %v", err)
	}
	sequence := f.journal.head.Sequence
	reject := func(want error) {
		t.Helper()
		if command, err := f.owner.RecoverExisting(ctx, f.request); !errors.Is(err, want) || command != nil ||
			f.journal.head.Sequence != sequence || f.journal.head.Pending == nil || f.backend.workloadAttempts != 1 {
			t.Fatalf("recovery without the exact live permit changed the effect or its journal: %+v, %v", command, err)
		}
	}
	f.permitErr = routeledger.ErrUnavailable
	reject(ErrUnavailable)
	f.permitErr = nil
	f.permitEdit.Epoch++
	f.permitEdit.Change.PreviousEpoch++
	reject(ErrConflict)
	f.permitEdit = f.edit
	f.backend.beforeRead = func() { f.authority.deny = true }
	reject(ErrDenied)
	f.authority.deny = false
	command, err := f.owner.RecoverExisting(ctx, f.request)
	if err != nil || command == nil || command.State != Committed || command.Outcome == nil ||
		*command.Outcome != f.backend.state || f.journal.head.Pending != nil || f.backend.workloadAttempts != 1 || f.authority.loads != 1 {
		t.Fatalf("recovery did not settle the exact observed effect without another PATCH: %+v, %v", command, err)
	}
	result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit)
	if err != nil || result != routeledger.SlotApplied {
		t.Fatalf("recovered outcome could not settle the original slot: %s, %v", result, err)
	}
}

func TestWorkloadBaseAdmissionBlocksNewDispatchAndPreservesSettlement(t *testing.T) {
	fixture := newRoutedWorkloadFixture(t)
	ctx := t.Context()
	owner, journal, backend, authority := fixture.owner, fixture.journal, fixture.backend, fixture.authority
	head := *journal.head

	journal.head.BaseAdmission = nil
	if _, err := owner.Execute(ctx, fixture.request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("historical open gate without admission could reserve: %v", err)
	}
	journal.head = &head

	authority.policyGeneration++
	if _, err := owner.Execute(ctx, fixture.request); !errors.Is(err, ErrStale) {
		t.Fatalf("a different policy generation could reserve: %v", err)
	}
	authority.policyGeneration = 0
	authority.admission = func() error { return ErrUnavailable }
	if _, err := owner.Execute(ctx, fixture.request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable base policy could reserve: %v", err)
	}
	if journal.head.Sequence != head.Sequence || journal.commands[fixture.request.ID] != nil || backend.workloadAttempts != 0 {
		t.Fatalf("rejected admission advanced the journal or sent a PATCH: %+v", journal.head)
	}

	authority.admission = func() error {
		if journal.head.Pending != nil {
			return ErrUnavailable
		}
		return nil
	}
	if _, err := owner.Execute(ctx, fixture.request); !errors.Is(err, ErrUnavailable) ||
		journal.head.Pending == nil || journal.head.Pending.State != Reserved || backend.workloadAttempts != 0 {
		t.Fatalf("policy changed after reservation: %+v, %v, PATCH attempts %d",
			journal.head, err, backend.workloadAttempts)
	}

	authority.admission = func() error { return ErrUnavailable }
	successor := fixture.request.Pair
	successor.Generation++
	fixture.prepare(t, successor, fixture.request.ControllerIdentity)
	fixture.install(t, successor, fixture.request.ControllerIdentity)
	if terminal := journal.commands[fixture.request.ID]; terminal == nil || terminal.State != Stopped || backend.workloadAttempts != 0 {
		t.Fatalf("closing could not settle the original reservation: %+v, PATCH attempts %d", terminal, backend.workloadAttempts)
	}
}

func TestRoutedWorkloadDeactivationRequiresExactReservationAndPhysicalScale(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	ctx := t.Context()
	apply := f.request
	if command, err := f.owner.Execute(ctx, apply); err != nil || command.State != Committed {
		t.Fatalf("initial routed command = %s, %v", command.State, err)
	}
	request := f.deactivation(t)
	head := f.journal.head.Sequence
	f.permitErr = routeledger.ErrConflict
	if _, err := f.owner.Execute(ctx, request); !errors.Is(err, ErrDenied) {
		t.Fatalf("deactivation while route denies the reserve: %v", err)
	}
	f.permitErr = nil
	f.permitEdit.Epoch++
	if _, err := f.owner.Execute(ctx, request); !errors.Is(err, ErrDenied) {
		t.Fatalf("deactivation with the wrong successor epoch: %v", err)
	}
	f.permitEdit = f.edit
	if f.journal.head.Sequence != head || f.backend.workloadAttempts != 1 || f.backend.replicas != 1 {
		t.Fatal("a refused deactivation reached the workload journal or wrote the Deployment")
	}

	// A write response can be lost or disagree with the independent read.
	// A matching marker alone never confirms zero or the original template.
	f.backend.leaveReplicas = true
	f.backend.loseResponse = true
	if _, err := f.owner.Execute(ctx, request); !errors.Is(err, ErrUnavailable) || f.journal.head.Pending == nil {
		t.Fatalf("marker without confirmed zero replicas settled: %v", err)
	}
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); result != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("independent terminal read returned %q, %v for an unresolved deactivation", result, err)
	}
	f.backend.replicas = 0
	pinnedTemplate := f.backend.templateDigest
	f.backend.templateDigest = "sha256:" + strings.Repeat("9", 64)
	if _, err := f.owner.Execute(ctx, request); !errors.Is(err, ErrUnavailable) || f.journal.head.Pending == nil {
		t.Fatalf("modified template settled the deactivation: %v", err)
	}
	f.backend.templateDigest = pinnedTemplate
	command, err := f.owner.Execute(ctx, request)
	if err != nil || command.State != Committed || command.Rollout == nil || command.Rollout.Edit != f.edit ||
		command.Patch.BeforeTemplateDigest != pinnedTemplate || command.Patch.Workload.Retire || !command.Patch.Workload.Deactivate ||
		command.Patch.Workload.Replicas != 0 || len(command.Patch.Workload.Template) != 0 || f.backend.workloadAttempts != 2 {
		t.Fatalf("resolved deactivation = %+v, %v, dispatches %d", command, err, f.backend.workloadAttempts)
	}
	if _, err := RoutedCommandMarker(f.owner.key, f.owner.object, request.ComponentID, *command.Rollout); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deactivated slot qualified for sampling: %v", err)
	}
	reinterpret := request
	reinterpret.Deactivate = false
	reinterpret.Retire = true
	if _, err := f.owner.Execute(ctx, reinterpret); !errors.Is(err, ErrConflict) {
		t.Fatalf("deactivation was replayed as retirement: %v", err)
	}
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); result != routeledger.SlotDeactivated || err != nil {
		t.Fatalf("committed deactivation settlement = %q, %v", result, err)
	}
}

func TestRoutedWorkloadDeactivationNeedsKnownSlotAndUnambiguousMode(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	request := f.deactivation(t)
	if _, err := f.owner.Execute(t.Context(), request); !errors.Is(err, ErrStale) {
		t.Fatalf("untouched bootstrap slot accepted deactivation: %v", err)
	}
	unrouted := *f.owner
	unrouted.routed = nil
	if _, err := unrouted.Execute(t.Context(), request); !errors.Is(err, ErrDenied) {
		t.Fatalf("unrouted slot accepted deactivation: %v", err)
	}
	for _, change := range []WorkloadChange{{Deactivate: true, Retire: true}, {Deactivate: true, Replicas: 1},
		{Deactivate: true, Template: json.RawMessage(`{"spec":{}}`)}} {
		if _, _, err := NormalizeChange(change); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid deactivation change = %+v, %v", change, err)
		}
	}
	_, retirement, err := NormalizeChange(WorkloadChange{Retire: true})
	if err != nil || retirement == request.ChangeDigest {
		t.Fatalf("deactivation reused the retirement digest: %v", err)
	}
}

func TestRoutedWorkloadDeactivationDuringHandoffRequiresPhysicalEvidence(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	if _, err := f.owner.Execute(t.Context(), f.request); err != nil {
		t.Fatal(err)
	}
	request := f.deactivation(t)
	f.backend.leaveReplicas = true
	if _, err := f.owner.Execute(t.Context(), request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a marker alone settled deactivation before handoff: %v", err)
	}
	successor := request.Pair
	successor.Generation++
	const controller = "successor"
	f.prepare(t, successor, controller)
	if _, err := f.owner.AdvanceGate(t.Context(), controller, successor); !errors.Is(err, ErrUnavailable) || f.journal.head.Pending == nil {
		t.Fatalf("successor settled a marker with nonzero replicas: %v", err)
	}
	f.backend.replicas = 0
	f.install(t, successor, controller)
	if result, err := f.owner.ConfirmSlotSettlement(t.Context(), f.scope, f.edit); result != routeledger.SlotDeactivated || err != nil || f.backend.workloadAttempts != 2 {
		t.Fatalf("successor settlement = %q, %v, writes %d", result, err, f.backend.workloadAttempts)
	}
}

func TestPostgresRoutedWorkloadDeactivation(t *testing.T) {
	ctx := t.Context()
	journal, err := OpenPostgresStore(ctx, journalTestConfig(t), new(journalTestWAL))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	f := newRoutedWorkloadFixture(t)
	f.owner.journal = journal
	f.backend.state.Gate = bootstrapGate
	pair, controller := f.request.Pair, f.request.ControllerIdentity
	if _, err := f.owner.Prepare(ctx, 0, pair, controller); err != nil {
		t.Fatal(err)
	}
	installed, err := f.owner.AdvanceGate(ctx, controller, pair)
	if err != nil || installed.Fence == nil || installed.Fence.State != Installed {
		t.Fatalf("installing routed workload gate: %+v, %v", installed, err)
	}
	at := installed.Fence.InstalledAt.Truncate(time.Millisecond).Add(time.Millisecond)
	if wait := time.Until(at); wait > 0 {
		time.Sleep(wait)
	}
	workload, err := f.owner.AttestInstalled(ctx, pair, controller, at)
	if err != nil {
		t.Fatal(err)
	}
	route := fenceproof.Proof{Target: store.FenceTarget{Kind: "routes", TargetID: f.scope.TargetID}, Mechanism: installedMechanism, EvidenceRef: "route-install"}
	route.Attestation, err = f.owner.proofs.Signer.Sign(time.Now().UTC(), fenceproof.Attempt{Address: fenceproof.Address(f.scope.Address),
		Generation: pair.Generation, Revision: pair.Revision, TargetsDigest: pair.TargetsDigest, ObservedAt: at,
		RequestedAt: installed.Fence.InstalledAt, Kind: route.Target.Kind, TargetID: route.Target.TargetID,
		Mechanism: route.Mechanism, EvidenceRef: route.EvidenceRef})
	if err != nil {
		t.Fatal(err)
	}
	barrier := BarrierSubmission{ObservedAt: at, Targets: []store.FenceTarget{workload.Target, route.Target}, Proofs: []fenceproof.Proof{workload, route}}
	if _, err := f.owner.BeginOpen(ctx, installed.Fence.Sequence, controller, barrier); err != nil {
		t.Fatal(err)
	}
	if opened, err := f.owner.AdvanceGate(ctx, controller, pair); err != nil || opened.Fence == nil || opened.Fence.State != Open {
		t.Fatalf("opening routed workload gate: %+v, %v", opened, err)
	}
	if _, err := f.owner.Execute(ctx, f.request); err != nil {
		t.Fatal(err)
	}
	request := f.deactivation(t)
	f.backend.loseResponse = true
	command, err := f.owner.Execute(ctx, request)
	if err != nil || command.State != Committed || command.Rollout == nil || command.Rollout.Edit != f.edit ||
		command.Patch.BeforeTemplateDigest != f.backend.templateDigest || f.backend.replicas != 0 {
		t.Fatalf("deactivation journal roundtrip = %+v, %v", command, err)
	}
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); result != routeledger.SlotDeactivated || err != nil || f.backend.workloadAttempts != 2 {
		t.Fatalf("deactivation settlement = %q, %v, writes %d", result, err, f.backend.workloadAttempts)
	}
}

func TestRoutedWorkloadUnissuedSettlement(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	ctx := t.Context()
	check := func(want routeledger.SlotEditResult, wantErr error) {
		t.Helper()
		if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); !errors.Is(err, wantErr) || result != want {
			t.Fatalf("settlement = %q, %v, want %q, %v", result, err, want, wantErr)
		}
	}
	check("", ErrUnavailable)

	// Reinstalling the same pair leaves the edit eligible after opening again.
	f.prepare(t, f.request.Pair, f.request.ControllerIdentity)
	f.install(t, f.request.Pair, f.request.ControllerIdentity)
	check("", ErrUnavailable)

	successor := f.request.Pair
	successor.Generation++
	const controller = "successor"
	f.prepare(t, successor, controller)
	check("", ErrUnavailable)
	f.install(t, successor, controller)

	installed := f.backend.state
	f.backend.state.Gate = bootstrapGate
	check("", ErrUnavailable)
	f.backend.state = installed
	check(routeledger.SlotStopped, nil)

	// A subsequent close during the physical read invalidates the bracket.
	f.backend.beforeRead = func() { f.prepare(t, successor, controller) }
	check("", ErrUnavailable)
	if f.backend.workloadAttempts != 0 || f.permitReads != 0 {
		t.Fatal("settlement attempted a workload write or requested a route permit")
	}
}

func TestRoutedWorkloadUnconfirmedReservationDoesNotDispatch(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	ctx := t.Context()
	replica := *f.owner
	replica.journal = testReservationJournal{Journal: f.journal}
	if _, err := replica.Execute(ctx, f.request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("reservation without WAL confirmation: %v", err)
	}
	if _, err := f.owner.Execute(ctx, f.request); !errors.Is(err, ErrUnavailable) ||
		f.backend.workloadAttempts != 0 || f.permitReads != 1 {
		t.Fatalf("unconfirmed reservation acquired another dispatch: %v", err)
	}
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); !errors.Is(err, ErrUnavailable) || result != "" {
		t.Fatalf("an unresolved journal entry settled without evidence: %q, %v", result, err)
	}
	successor := f.request.Pair
	successor.Revision++
	f.prepare(t, successor, f.request.ControllerIdentity)
	f.install(t, successor, f.request.ControllerIdentity)
	if result, err := f.owner.ConfirmSlotSettlement(ctx, f.scope, f.edit); err != nil || result != routeledger.SlotStopped ||
		f.backend.workloadAttempts != 0 || f.permitReads != 1 {
		t.Fatalf("successor did not recover the confirmed stop: %q, %v", result, err)
	}
}

type routedWorkloadFixture struct {
	owner     *Owner
	journal   *routedTestJournal
	backend   *routedTestBackend
	authority *testFenceAuthority
	scope     routeledger.Scope
	request   WorkRequest
	edit      routeledger.SlotEdit

	permitEdit  routeledger.SlotEdit
	permitErr   error
	permitReads int
}

func newRoutedWorkloadFixture(t *testing.T) *routedWorkloadFixture {
	t.Helper()
	key := Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot-a", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}}
	object := Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	scope := routeledger.Scope{InstallationID: key.InstallationID, Address: key.Address, TargetID: "edge", RouteID: "route", RouteVersion: "v1"}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "workloads", TargetID: key.TargetID}, {Kind: "routes", TargetID: scope.TargetID},
	})
	if !ok {
		t.Fatal("invalid protected target fixture")
	}
	change, changeDigest, err := NormalizeChange(WorkloadChange{Replicas: 1, Template: json.RawMessage(`{"spec":{"containers":[{"name":"web","image":"example.test/web"}]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	request := WorkRequest{ID: "apply", ControllerIdentity: "controller", ComponentID: "web",
		Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: digest}, ChangeDigest: changeDigest}
	edit := routeledger.SlotEdit{
		Slot:   routeledger.DeploymentSlot{TargetID: key.TargetID, ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, DeploymentUID: object.UID},
		Fence:  routeFence(request.Pair, request.ControllerIdentity),
		Change: routeledger.SlotChange{TargetID: key.TargetID, CommandID: request.ID, ChangeDigest: request.ChangeDigest},
		Epoch:  1,
	}
	now := time.Now().UTC()
	head := Fence{Key: key, Object: object, Pair: request.Pair, ControllerIdentity: request.ControllerIdentity,
		Epoch: 1, Sequence: 1, State: Opening, LastCommand: emptyCommand, RouteScope: &scope,
		InstalledAt: now.Add(-time.Second), BarrierExpiresAt: now.Add(time.Minute), BarrierDigest: digest}
	head.BaseAdmission = &BaseAdmission{Key: key, Pair: request.Pair, ControllerIdentity: request.ControllerIdentity}
	head.Gate = gateMarker(head)
	head.State = Open
	fixture := &routedWorkloadFixture{
		journal: &routedTestJournal{head: &head, commands: make(map[string]*Command)},
		backend: &routedTestBackend{testFenceBackend: testFenceBackend{
			state: ObjectState{Object: object, ResourceVersion: "1", Gate: head.Gate, Command: head.LastCommand},
		}},
		authority: &testFenceAuthority{change: change},
		scope:     scope, request: request, edit: edit, permitEdit: edit,
	}
	fixture.owner, err = NewRoutedOwner(key, object, fixture.journal, fixture.backend, fixture.authority,
		testBarrierTrust(t, targets), RoutedSlotConfig{Scope: scope, ComponentID: request.ComponentID, Permits: fixture})
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *routedWorkloadFixture) ReadReservedSlotEdit(_ context.Context, scope routeledger.Scope, fence routeledger.Fence,
	targetID, commandID, changeDigest string) (routeledger.SlotEdit, error) {
	f.permitReads++
	if scope != f.scope || fence != f.edit.Fence || targetID != f.edit.Slot.TargetID ||
		commandID != f.edit.Change.CommandID || changeDigest != f.edit.Change.ChangeDigest {
		return routeledger.SlotEdit{}, routeledger.ErrInvalid
	}
	return f.permitEdit, f.permitErr
}

func (f *routedWorkloadFixture) deactivation(t *testing.T) WorkRequest {
	t.Helper()
	change, digest, err := NormalizeChange(WorkloadChange{Deactivate: true})
	if err != nil {
		t.Fatal(err)
	}
	request := f.request
	request.ID, request.ChangeDigest, request.Deactivate = "deactivate", digest, true
	f.authority.change = change
	f.edit.Epoch++
	f.edit.Change.CommandID, f.edit.Change.ChangeDigest = request.ID, request.ChangeDigest
	f.edit.Change.PreviousEpoch = f.edit.Epoch - 1
	f.permitEdit = f.edit
	return request
}

func (f *routedWorkloadFixture) prepare(t *testing.T, pair Pair, controller string) {
	t.Helper()
	if _, err := f.owner.Prepare(t.Context(), f.journal.head.Sequence, pair, controller); err != nil {
		t.Fatal(err)
	}
}

func (f *routedWorkloadFixture) install(t *testing.T, pair Pair, controller string) {
	t.Helper()
	result, err := f.owner.AdvanceGate(t.Context(), controller, pair)
	if err != nil || result.Fence == nil || result.Fence.State != Installed {
		t.Fatalf("installing physical fence: %+v, %v", result, err)
	}
}

type routedTestJournal struct {
	head     *Fence
	commands map[string]*Command
}

func (j *routedTestJournal) Read(_ context.Context, key Key, id string) (Snapshot, error) {
	if key != j.head.Key {
		return Snapshot{}, ErrDenied
	}
	return Snapshot{Fence: j.head, Command: j.commands[id], ReadAt: time.Now().UTC()}, nil
}

func (j *routedTestJournal) LatestCommitted(_ context.Context, key Key, sequence int64) (*Command, error) {
	if key != j.head.Key || sequence != j.head.Sequence {
		return nil, ErrStale
	}
	for _, command := range j.commands {
		if command.State == Committed && command.Patch.Command == j.head.LastCommand {
			return command, nil
		}
	}
	return nil, nil
}

func (j *routedTestJournal) CompareAndSwap(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error) {
	id := ""
	if command != nil {
		id = command.ID
	}
	current, err := j.Read(ctx, next.Key, id)
	if err != nil {
		return Snapshot{}, err
	}
	if current.Fence.Sequence != expected || next.Sequence != expected+1 {
		return Snapshot{}, ErrStale
	}
	if err := checkJournalTransition(current, next, command); err != nil {
		return Snapshot{}, err
	}
	j.head = &next
	if command != nil {
		j.commands[id] = command
	}
	return j.Read(ctx, next.Key, id)
}

type routedTestBackend struct {
	testFenceBackend
	beforeRead       func()
	workloadAttempts int
	replicas         int32
	templateDigest   string
	leaveReplicas    bool
}

func (b *routedTestBackend) Read(ctx context.Context) (ObjectState, error) {
	if b.beforeRead != nil {
		hook := b.beforeRead
		b.beforeRead = nil
		hook()
	}
	return b.testFenceBackend.Read(ctx)
}

func (b *routedTestBackend) Apply(ctx context.Context, patch Patch) error {
	if patch.Workload != nil {
		b.workloadAttempts++
	}
	err := b.testFenceBackend.Apply(ctx, patch)
	if patch.Workload != nil && b.state.Command == patch.Command {
		if !b.leaveReplicas {
			b.replicas = patch.Workload.Replicas
		}
		if len(patch.Workload.Template) != 0 {
			b.templateDigest = "sha256:" + hashBytes(patch.Workload.Template)
		}
	}
	return err
}

func (b *routedTestBackend) ReadDeactivation(ctx context.Context) (DeactivationState, error) {
	state, err := b.Read(ctx)
	return DeactivationState{ObjectState: state, Replicas: b.replicas, TemplateDigest: b.templateDigest}, err
}
