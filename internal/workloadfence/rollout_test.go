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

func (j *routedTestJournal) LatestCommitted(context.Context, Key, int64) (*Command, error) {
	return nil, ErrUnavailable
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
	return b.testFenceBackend.Apply(ctx, patch)
}
