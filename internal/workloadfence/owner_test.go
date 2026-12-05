// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestPostgresWorkloadFenceOwner(t *testing.T) {
	ctx := t.Context()
	config := journalTestConfig(t)
	wal := new(journalTestWAL)
	first, err := OpenPostgresStore(ctx, config, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := OpenPostgresStore(ctx, config, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	key := Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}}
	object := Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	backend := &testFenceBackend{state: ObjectState{Object: object, ResourceVersion: "1", Gate: bootstrapGate, Command: emptyCommand}}
	change, digest, err := NormalizeChange(WorkloadChange{Replicas: 2, Template: json.RawMessage(`{"spec":{"containers":[{"name":"web","image":"example.test/web"}]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	authority := &testFenceAuthority{change: change}
	newOwner := func(journal Journal) *Owner {
		t.Helper()
		owner, err := NewOwner(key, object, journal, backend, authority)
		if err != nil {
			t.Fatal(err)
		}
		return owner
	}
	one, two := newOwner(first), newOwner(second)
	advance := func(owner *Owner, state FenceState) Snapshot {
		t.Helper()
		result, err := owner.AdvanceGate(ctx)
		if err != nil || result.Fence == nil || result.Fence.State != state {
			t.Fatalf("advance to %s: %+v, %v", state, result, err)
		}
		return result
	}
	prepare := func(owner *Owner, pair Pair, controller string) {
		t.Helper()
		head, err := owner.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Prepare(ctx, head.Sequence, pair, controller); err != nil {
			t.Fatal(err)
		}
	}
	open := func(owner *Owner, snapshot Snapshot, controller string) {
		t.Helper()
		if _, err := owner.BeginOpen(ctx, snapshot.Fence.Sequence, controller); err != nil {
			t.Fatal(err)
		}
		advance(owner, Open)
	}
	role := "controller-a"
	pair := Pair{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)}
	prepare(one, pair, role)
	open(two, advance(one, Installed), role)
	initial, err := one.Observe(ctx, pair)
	if err != nil || initial.State != Open {
		t.Fatalf("initial open fence: %+v, %v", initial, err)
	}
	authority.deny = true
	if observation, err := one.Observe(ctx, pair); !errors.Is(err, ErrUnavailable) || observation.State != "" {
		t.Fatalf("revoked authority read: %+v, %v", observation, err)
	}
	authority.deny = false

	request := WorkRequest{ID: "first", ControllerIdentity: role, ComponentID: "web", Pair: pair, ChangeDigest: digest}
	backend.loseResponse = true
	committed, err := one.Execute(ctx, request)
	if err != nil || committed.State != Committed || committed.Outcome == nil || backend.workloadWrites != 1 || authority.loads != 1 {
		t.Fatalf("lost native response: %+v, %v, writes %d", committed, err, backend.workloadWrites)
	}
	replay, err := two.Execute(ctx, request)
	if err != nil || replay.IntentDigest != committed.IntentDigest || backend.workloadWrites != 1 {
		t.Fatalf("exact replay dispatched again: %+v, %v", replay, err)
	}
	changed := request
	changed.ComponentID = "other"
	if _, err := two.Execute(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed command ID replay: %v", err)
	}

	successor := Pair{Generation: 2, Revision: 1, TargetsDigest: pair.TargetsDigest}
	request.ID = "delayed"
	backend.beforeWorkload = func() {
		prepare(two, successor, "controller-b")
		advance(two, Installed)
	}
	stopped, err := one.Execute(ctx, request)
	if err != nil || stopped.State != Stopped || stopped.Outcome == nil || backend.workloadWrites != 1 {
		t.Fatalf("late command was not resolved as stopped: %+v, %v, writes %d", stopped, err, backend.workloadWrites)
	}
	if _, err := one.Observe(ctx, pair); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("old fence is still observable: %v", err)
	}
	pair, role = successor, "controller-b"
	current, err := second.Read(ctx, key, "")
	if err != nil {
		t.Fatal(err)
	}
	open(two, current, role)
	beforeClose, err := one.Observe(ctx, pair)
	if err != nil {
		t.Fatal(err)
	}

	unconfirmed := newOwner(testReservationJournal{Journal: first})
	blocked := WorkRequest{ID: "unconfirmed", ControllerIdentity: role, ComponentID: "web", Pair: pair, ChangeDigest: digest}
	if _, err := unconfirmed.Execute(ctx, blocked); !errors.Is(err, ErrUnavailable) || backend.workloadWrites != 1 {
		t.Fatalf("unconfirmed dispatch reached backend: %v, writes %d", err, backend.workloadWrites)
	}
	if _, err := two.Observe(ctx, pair); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unresolved command was absent from proof: %v", err)
	}
	if _, err := two.Execute(ctx, blocked); !errors.Is(err, ErrUnavailable) || backend.workloadWrites != 1 {
		t.Fatalf("an existing reservation was dispatched: %v, writes %d", err, backend.workloadWrites)
	}
	prepare(one, pair, role)
	open(two, advance(one, Installed), role)
	afterClose, err := two.Observe(ctx, pair)
	if err != nil || afterClose.InventoryDigest == beforeClose.InventoryDigest || afterClose.SnapshotID == beforeClose.SnapshotID {
		t.Fatalf("same-pair reopen reused evidence: %+v, %v", afterClose, err)
	}
	terminal, err := one.Execute(ctx, blocked)
	if err != nil || terminal.State != Stopped || backend.workloadWrites != 1 {
		t.Fatalf("unconfirmed command did not stop: %+v, %v, writes %d", terminal, err, backend.workloadWrites)
	}
}

type testReservationJournal struct{ Journal }

func (j testReservationJournal) CompareAndSwap(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error) {
	result, err := j.Journal.CompareAndSwap(ctx, expected, next, command)
	if err == nil && command != nil && command.State == Reserved {
		return Snapshot{}, ErrUnavailable
	}
	return result, err
}

type testFenceAuthority struct {
	change WorkloadChange
	deny   bool
	loads  int
}

func (a *testFenceAuthority) AuthorizeGate(context.Context, GateAction, Key, Pair, string) error {
	if a.deny {
		return ErrDenied
	}
	return nil
}

func (a *testFenceAuthority) LoadChange(context.Context, Key, WorkRequest) (WorkloadChange, error) {
	a.loads++
	if a.deny {
		return WorkloadChange{}, ErrDenied
	}
	return a.change, nil
}

type testFenceBackend struct {
	state          ObjectState
	beforeWorkload func()
	loseResponse   bool
	workloadWrites int
}

func (b *testFenceBackend) Read(context.Context) (ObjectState, error) { return b.state, nil }

func (b *testFenceBackend) Apply(_ context.Context, plan Patch) error {
	if plan.Workload != nil && b.beforeWorkload != nil {
		hook := b.beforeWorkload
		b.beforeWorkload = nil
		hook()
	}
	if b.state != plan.Before {
		return ErrStale
	}
	if plan.Workload != nil {
		b.workloadWrites++
	}
	b.state.Gate, b.state.Command = plan.Gate, plan.Command
	version, err := strconv.Atoi(b.state.ResourceVersion)
	if err != nil {
		return err
	}
	b.state.ResourceVersion = strconv.Itoa(version + 1)
	if b.loseResponse {
		return ErrUnavailable
	}
	return nil
}
