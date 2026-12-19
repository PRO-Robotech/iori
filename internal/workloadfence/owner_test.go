// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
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
	targets, inventoryDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "workloads", TargetID: key.TargetID}, {Kind: "routes", TargetID: "edge"},
	})
	if !ok {
		t.Fatal("invalid protected target fixture")
	}
	proofs := testBarrierTrust(t, targets)
	newOwner := func(journal Journal) *Owner {
		t.Helper()
		owner, err := NewOwner(key, object, journal, backend, authority, proofs)
		if err != nil {
			t.Fatal(err)
		}
		return owner
	}
	one, two := newOwner(first), newOwner(second)
	advance := func(owner *Owner, state FenceState) Snapshot {
		t.Helper()
		cursor, err := first.Read(ctx, key, "")
		if err != nil || cursor.Fence == nil {
			t.Fatalf("read gate cursor: %+v %v", cursor, err)
		}
		result, err := owner.AdvanceGate(ctx, cursor.Fence.ControllerIdentity, cursor.Fence.Pair)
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
	open := func(owner *Owner, snapshot Snapshot, controller string) BarrierSubmission {
		t.Helper()
		fence := snapshot.Fence
		point := fence.InstalledAt.Truncate(time.Millisecond).Add(time.Millisecond)
		if wait := time.Until(point); wait > 0 {
			time.Sleep(wait)
		}
		workload, err := owner.AttestInstalled(ctx, fence.Pair, controller, point)
		if err != nil {
			t.Fatal(err)
		}
		route := fenceproof.Proof{Target: store.FenceTarget{Kind: "routes", TargetID: "edge"}, Mechanism: installedMechanism, EvidenceRef: "edge-install"}
		route.Attestation, err = proofs.Signer.Sign(time.Now().UTC(), fenceproof.Attempt{Address: fenceproof.Address(key.Address),
			Generation: fence.Pair.Generation, Revision: fence.Pair.Revision, TargetsDigest: fence.Pair.TargetsDigest,
			ObservedAt: point, RequestedAt: fence.InstalledAt, Kind: route.Target.Kind, TargetID: route.Target.TargetID,
			Mechanism: route.Mechanism, EvidenceRef: route.EvidenceRef})
		if err != nil {
			t.Fatal(err)
		}
		incomplete := BarrierSubmission{ObservedAt: point, Targets: targets, Proofs: []fenceproof.Proof{workload}}
		if _, err := owner.BeginOpen(ctx, fence.Sequence, controller, incomplete); !errors.Is(err, ErrDenied) {
			t.Fatalf("incomplete barrier opened the fence: %v", err)
		}
		bundle := incomplete
		bundle.Proofs = append(bundle.Proofs, route)
		closedObject := backend.state
		authority.admission = func() error { return ErrUnavailable }
		if _, err := owner.BeginOpen(ctx, fence.Sequence, controller, bundle); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unavailable base policy did not block opening: %v", err)
		}
		authority.admission = nil
		opening, err := owner.BeginOpen(ctx, fence.Sequence, controller, bundle)
		if err != nil {
			t.Fatal(err)
		}
		authority.admission = func() error { return ErrUnavailable }
		if _, err := owner.AdvanceGate(ctx, controller, fence.Pair); !errors.Is(err, ErrUnavailable) || backend.state != closedObject {
			t.Fatalf("policy closed during opening dispatched a PATCH: %+v, %v", backend.state, err)
		}
		if opening.Fence == nil || !opening.Fence.BaseAdmission.matches(*opening.Fence) {
			t.Fatalf("opening did not durably bind its base admission: %+v", opening)
		}
		authority.admission = nil
		advance(owner, Open)
		return bundle
	}
	role := "controller-a"
	pair := Pair{Generation: 1, Revision: 1, TargetsDigest: inventoryDigest}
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
	interrupted := newOwner(testSettlementJournal{Journal: first})
	if command, err := interrupted.Execute(ctx, request); !errors.Is(err, ErrUnavailable) || command.ID != "" || backend.workloadWrites != 1 || authority.loads != 1 {
		t.Fatalf("lost command settlement: %+v, %v, writes %d", command, err, backend.workloadWrites)
	}
	if _, err := two.Observe(ctx, pair); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("pending command allowed observation: %v", err)
	}
	missing := request
	missing.ID = "no-match"
	if command, err := two.RecoverExisting(ctx, missing); err != nil || command != nil {
		t.Fatalf("missing command recovery: %+v, %v", command, err)
	}
	changed := request
	changed.ChangeDigest = "sha256:" + strings.Repeat("f", 64)
	if command, err := two.RecoverExisting(ctx, changed); !errors.Is(err, ErrConflict) || command != nil {
		t.Fatalf("wrong digest recovered a command: %+v, %v", command, err)
	}
	authority.deny = true
	if hidden, err := two.RecoverExisting(ctx, request); !errors.Is(err, ErrDenied) || hidden != nil {
		t.Fatalf("revoked controller recovery exposed a result: %+v, %v", hidden, err)
	}
	authority.deny = false
	backend.beforeRead = func() { authority.deny = true }
	if hidden, err := two.RecoverExisting(ctx, request); !errors.Is(err, ErrDenied) || hidden != nil {
		t.Fatalf("revocation after native read exposed an outcome: %+v, %v", hidden, err)
	}
	backend.beforeRead = nil
	authority.deny = false
	if _, err := two.Observe(ctx, pair); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("revoked recovery settled the pending command: %v", err)
	}
	committed, err := two.RecoverExisting(ctx, request)
	if err != nil || committed == nil || committed.State != Committed || committed.Outcome == nil ||
		*committed.Outcome != backend.state || backend.workloadAttempts != 1 || backend.workloadWrites != 1 || authority.loads != 1 {
		t.Fatalf("read-only recovery after a lost native response: %+v, %v, attempts %d, writes %d", committed, err, backend.workloadAttempts, backend.workloadWrites)
	}
	if observation, err := two.Observe(ctx, pair); err != nil || observation.State != Open {
		t.Fatalf("settled command still blocks observation: %+v, %v", observation, err)
	}
	authority.deny = true
	if hidden, err := two.Execute(ctx, request); !errors.Is(err, ErrDenied) || hidden.ID != "" || backend.workloadWrites != 1 {
		t.Fatalf("revoked controller replay exposed a result or dispatched: %+v, %v", hidden, err)
	}
	authority.deny = false
	replay, err := two.Execute(ctx, request)
	if err != nil || replay.IntentDigest != committed.IntentDigest || backend.workloadWrites != 1 {
		t.Fatalf("exact replay dispatched again: %+v, %v", replay, err)
	}
	changed = request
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
	previous := request
	previous.ID = "first"
	if command, err := one.RecoverExisting(ctx, previous); !errors.Is(err, ErrStale) || command != nil {
		t.Fatalf("previous pair recovered a command after handoff: %+v, %v", command, err)
	}
	pair, role = successor, "controller-b"
	current, err := second.Read(ctx, key, "")
	if err != nil {
		t.Fatal(err)
	}
	oldBundle := open(two, current, role)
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
	loads := authority.loads
	attempts := backend.workloadAttempts
	if command, err := two.RecoverExisting(ctx, blocked); !errors.Is(err, ErrUnavailable) || command != nil ||
		backend.workloadAttempts != attempts || backend.workloadWrites != 1 || authority.loads != loads {
		t.Fatalf("same-resourceVersion reservation did not stay closed: %+v, %v, writes %d", command, err, backend.workloadWrites)
	}
	if _, err := two.Execute(ctx, blocked); !errors.Is(err, ErrUnavailable) || backend.workloadWrites != 1 {
		t.Fatalf("an existing reservation was dispatched: %v, writes %d", err, backend.workloadWrites)
	}
	prepare(one, pair, role)
	newCycle := advance(one, Installed)
	if _, err := two.BeginOpen(ctx, newCycle.Fence.Sequence, role, oldBundle); !errors.Is(err, ErrDenied) {
		t.Fatalf("previous close/open cycle's attestations reopened the same pair: %v", err)
	}
	open(two, newCycle, role)
	afterClose, err := two.Observe(ctx, pair)
	if err != nil || afterClose.InventoryDigest == beforeClose.InventoryDigest || afterClose.SnapshotID == beforeClose.SnapshotID {
		t.Fatalf("same-pair reopen reused evidence: %+v, %v", afterClose, err)
	}
	terminal, err := one.Execute(ctx, blocked)
	if err != nil || terminal.State != Stopped || backend.workloadWrites != 1 {
		t.Fatalf("unconfirmed command did not stop: %+v, %v, writes %d", terminal, err, backend.workloadWrites)
	}

	prepare(one, pair, role)
	if _, err := one.AdvanceGate(ctx, "wrong-controller", pair); !errors.Is(err, ErrDenied) {
		t.Fatalf("foreign controller advanced the same generation: %v", err)
	}
	next := pair
	next.Generation++
	closed, err := two.AdvanceGate(ctx, "controller-c", next)
	if err != nil || closed.Fence.State != Installed || closed.Fence.Pair != pair || closed.Fence.BarrierDigest != "" {
		t.Fatalf("successor did not settle the previous close without opening it: %+v, %v", closed, err)
	}
	prepare(two, next, "controller-c")
}

func TestScopedObservationReaderChecksLiveAuthorityInsidePhysicalSnapshot(t *testing.T) {
	key := Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid fixture target")
	}
	proofs := testBarrierTrust(t, targets)
	object := Object{ClusterID: "cluster", Namespace: key.Address.AccountID, NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	pair := Pair{Generation: 2, Revision: 3, TargetsDigest: digest}
	const controller = "controller-a"
	measured := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	checked := measured.Add(time.Second)

	for _, test := range []struct {
		name         string
		wrongKey     bool
		wrongPair    bool
		wrongControl bool
		installed    bool
		pending      bool
		noBarrier    bool
		physical     bool
		lateError    error
		newSequence  bool
		wantCalls    string
		wantErr      error
	}{
		{name: "complete scoped observation", wantCalls: "wal physical authority wal "},
		{name: "foreign key", wrongKey: true, wantErr: ErrDenied},
		{name: "different pair", wrongPair: true, wantCalls: "wal ", wantErr: ErrUnavailable},
		{name: "different persisted controller", wrongControl: true, wantCalls: "wal physical ", wantErr: ErrUnavailable},
		{name: "installed but closed fence", installed: true, wantCalls: "wal physical ", wantErr: ErrUnavailable},
		{name: "pending command", pending: true, wantCalls: "wal ", wantErr: ErrUnavailable},
		{name: "pending command with different pair", pending: true, wrongPair: true, wantCalls: "wal ", wantErr: ErrUnavailable},
		{name: "pending command without open barrier", pending: true, noBarrier: true, wantCalls: "wal ", wantErr: ErrUnavailable},
		{name: "different physical command marker", physical: true, wantCalls: "wal physical ", wantErr: ErrUnavailable},
		{name: "late revoked authorization", lateError: ErrDenied, wantCalls: "wal physical authority ", wantErr: ErrUnavailable},
		{name: "late authority unavailable", lateError: ErrUnavailable, wantCalls: "wal physical authority ", wantErr: ErrUnavailable},
		{name: "sequence changed after live authority", newSequence: true, wantCalls: "wal physical authority wal ", wantErr: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			first := Fence{Key: key, Pair: pair, Object: object, Sequence: 8, State: Open, Gate: "current-gate",
				LastCommand: "current-command", ControllerIdentity: controller, InstalledAt: measured.Add(-time.Second),
				BarrierExpiresAt: checked.Add(time.Second), BarrierDigest: digest}
			if test.wrongControl {
				first.ControllerIdentity = "controller-b"
			}
			if test.installed {
				first.State = Installed
			}
			if test.pending {
				first.Pending = &Command{ID: "pending-command"}
			}
			if test.noBarrier {
				first.BarrierDigest = ""
			}
			last := first
			if test.newSequence {
				last.Sequence++
			}
			state := ObjectState{Object: object, ResourceVersion: "1", Gate: first.Gate, Command: first.LastCommand}
			if test.physical {
				state.Command = "other-command"
			}
			var calls string
			var stages []ObservationStage
			journal := scopedObservationTestJournal{read: func(gotKey Key, command string) (Snapshot, error) {
				if gotKey != key || command != "" {
					t.Fatal("fence read selected another scope or requested a command")
				}
				if calls == "" {
					calls += "wal "
					return Snapshot{Fence: &first, ReadAt: measured}, nil
				}
				calls += "wal "
				return Snapshot{Fence: &last, ReadAt: checked}, nil
			}}
			backend := scopedObservationTestBackend{read: func() (ObjectState, error) {
				calls += "physical "
				return state, nil
			}}
			legacy := &testFenceAuthority{deny: true}
			owner, err := NewOwner(key, object, journal, backend, legacy, proofs)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewScopedObservationReader(owner, controller, nil); !errors.Is(err, ErrInvalid) {
				t.Fatal("scoped reader accepted missing late authority")
			}
			reader, err := NewScopedObservationReader(owner, controller, scopedObservationTestAuthority(
				func(gotKey Key, gotPair Pair, gotController string, gotState FenceState) error {
					calls += "authority "
					if len(stages) == 0 || stages[len(stages)-1] != ObservationLateAuthority {
						t.Fatal("late authority call did not start its timing stage")
					}
					if gotKey != key || gotPair != pair || gotController != controller || gotState != Open {
						t.Fatal("late authority received a different fence scope")
					}
					return test.lateError
				}))
			if err != nil {
				t.Fatal(err)
			}
			readKey, readPair := key, pair
			if test.wrongKey {
				readKey.TargetID = "other"
			}
			if test.wrongPair {
				readPair.Revision++
			}
			ctx := WithObservationStageObserver(t.Context(), func(stage ObservationStage) { stages = append(stages, stage) })
			var failures []ObservationFailure
			ctx = WithObservationFailureObserver(ctx, func(failure ObservationFailure) { failures = append(failures, failure) })
			observation, err := reader.Observe(ctx, readKey, readPair)
			wantStages := []ObservationStage{ObservationOpeningWAL, ObservationKubernetes, ObservationLateAuthority, ObservationClosingWAL}
			if !slices.Equal(stages, wantStages[:len(strings.Fields(test.wantCalls))]) {
				t.Fatalf("unexpected diagnostic stages: %v", stages)
			}
			var wantFailures []ObservationFailure
			if test.pending && !test.wrongPair && !test.noBarrier {
				wantFailures = []ObservationFailure{ObservationFailurePending}
			}
			if !slices.Equal(failures, wantFailures) {
				t.Fatalf("unexpected diagnostic failures: %v", failures)
			}
			if calls != test.wantCalls || !errors.Is(err, test.wantErr) {
				t.Fatalf("unexpected call order %q or observation error %v", calls, err)
			}
			if test.wantErr == nil {
				if observation.State != Open || observation.MeasuredAt != measured || observation.ReadAt != checked ||
					observation.InventoryDigest == "" || observation.SnapshotID == "" {
					t.Fatalf("incomplete observation: %+v", observation)
				}
			} else if observation != (Observation{}) {
				t.Fatal("failed scoped read returned fence evidence")
			}
			if test.installed {
				calls = ""
				legacy.deny = false
				ordinary, err := owner.Observe(t.Context(), pair)
				if err != nil || ordinary.State != Installed || calls != "wal physical wal " {
					t.Fatalf("ordinary observation lost installed evidence: calls=%q, err=%v", calls, err)
				}
			}
		})
	}
}

type scopedObservationTestJournal struct {
	Journal
	read func(Key, string) (Snapshot, error)
}

func (j scopedObservationTestJournal) Read(_ context.Context, key Key, id string) (Snapshot, error) {
	return j.read(key, id)
}

type scopedObservationTestBackend struct {
	Backend
	read func() (ObjectState, error)
}

func (b scopedObservationTestBackend) Read(context.Context) (ObjectState, error) {
	return b.read()
}

type scopedObservationTestAuthority func(Key, Pair, string, FenceState) error

func (a scopedObservationTestAuthority) AuthorizeScopedObservation(_ context.Context, key Key, pair Pair, controller string, state FenceState) error {
	return a(key, pair, controller, state)
}

func TestPostgresWorkloadRetirementOwner(t *testing.T) {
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

	const controller, component = "controller-a", "worker"
	key := Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}}
	object := Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	backend := &testRetirementBackend{testFenceBackend: testFenceBackend{
		state: ObjectState{Object: object, ResourceVersion: "1", Gate: bootstrapGate, Command: emptyCommand},
	}}
	apply, applyDigest, err := NormalizeChange(WorkloadChange{Replicas: 2, Template: json.RawMessage(`{"spec":{"containers":[{"name":"worker","image":"example.test/worker"}]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	retire, retireDigest, err := NormalizeChange(WorkloadChange{Retire: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := NormalizeChange(WorkloadChange{Retire: true, Template: apply.Template}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("retirement accepted a Pod template: %v", err)
	}
	authority := &testFenceAuthority{change: retire}
	targets, inventoryDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid protected target fixture")
	}
	proofs := testBarrierTrust(t, targets)
	newOwner := func(journal Journal) *Owner {
		t.Helper()
		owner, err := NewOwner(key, object, journal, backend, authority, proofs)
		if err != nil {
			t.Fatal(err)
		}
		return owner
	}
	one, two := newOwner(first), newOwner(second)
	prepare := func(pair Pair, role string) {
		t.Helper()
		head, err := one.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := one.Prepare(ctx, head.Sequence, pair, role); err != nil {
			t.Fatal(err)
		}
	}
	open := func(pair Pair, role string) {
		t.Helper()
		installed, err := two.AdvanceGate(ctx, role, pair)
		if err != nil || installed.Fence == nil || installed.Fence.State != Installed {
			t.Fatalf("installing fence: %+v, %v", installed, err)
		}
		point := installed.Fence.InstalledAt.Truncate(time.Millisecond).Add(time.Millisecond)
		if wait := time.Until(point); wait > 0 {
			time.Sleep(wait)
		}
		attestation, err := one.AttestInstalled(ctx, pair, role, point)
		if err != nil {
			t.Fatal(err)
		}
		bundle := BarrierSubmission{ObservedAt: point, Targets: targets, Proofs: []fenceproof.Proof{attestation}}
		if _, err := two.BeginOpen(ctx, installed.Fence.Sequence, role, bundle); err != nil {
			t.Fatal(err)
		}
		opened, err := one.AdvanceGate(ctx, role, pair)
		if err != nil || opened.Fence == nil || opened.Fence.State != Open {
			t.Fatalf("opening fence: %+v, %v", opened, err)
		}
	}
	pair := Pair{Generation: 1, Revision: 1, TargetsDigest: inventoryDigest}
	prepare(pair, controller)
	open(pair, controller)
	request := WorkRequest{ID: "retire", ComponentID: component, ControllerIdentity: controller, Pair: pair, ChangeDigest: retireDigest, Retire: true}
	assertStale := func(request WorkRequest, writes int) {
		t.Helper()
		if cmd, err := one.Execute(ctx, request); !errors.Is(err, ErrStale) || cmd.ID != "" || backend.workloadWrites != writes {
			t.Fatalf("unexpected dispatch of stale retirement: %+v, %v, writes %d", cmd, err, backend.workloadWrites)
		}
	}
	assertStale(request, 0)
	authority.change = apply
	initial, err := two.Execute(ctx, WorkRequest{ID: "apply", ComponentID: component, ControllerIdentity: controller, Pair: pair, ChangeDigest: applyDigest})
	if err != nil || initial.State != Committed || backend.workloadWrites != 1 {
		t.Fatalf("initial command: %+v, %v, writes %d", initial, err, backend.workloadWrites)
	}
	authority.change = retire
	assertStale(request, 1)

	request.Pair.Revision++
	prepare(request.Pair, controller)
	assertStale(request, 1)
	open(request.Pair, controller)
	if observed, err := two.ObserveRetirement(ctx, request); !errors.Is(err, ErrStale) || observed != (RetirementObservation{}) || backend.drainReads != 0 {
		t.Fatalf("drain without a committed retirement: %+v, %v, reads %d", observed, err, backend.drainReads)
	}

	backend.loseResponse = true
	committed, err := one.Execute(ctx, request)
	backend.loseResponse = false
	if err != nil || committed.State != Committed || committed.Outcome == nil || committed.Outcome.Object != object ||
		committed.Patch.Workload == nil || !committed.Patch.Workload.Retire || backend.workloadWrites != 2 {
		t.Fatalf("retirement after loss of write response: %+v, %v, writes %d", committed, err, backend.workloadWrites)
	}
	canonical, digest, err := NormalizeChange(*committed.Patch.Workload)
	if err != nil || canonical.Replicas != 0 || len(canonical.Template) != 0 || digest != retireDigest {
		t.Fatalf("journal round trip changed retirement digest or template: %q, %q, %v", canonical.Template, digest, err)
	}
	loads := authority.loads
	replay, err := two.Execute(ctx, request)
	if err != nil || replay.State != Committed || replay.IntentDigest != committed.IntentDigest || replay.Patch.Command != committed.Patch.Command ||
		backend.workloadWrites != 2 || authority.loads != loads {
		t.Fatalf("exact replay did not preserve the committed command: %+v, %v, writes %d", replay, err, backend.workloadWrites)
	}
	changed := request
	changed.Retire = false
	if _, err := two.Execute(ctx, changed); !errors.Is(err, ErrConflict) || backend.workloadWrites != 2 {
		t.Fatalf("replay accepted changed command kind: %v, writes %d", err, backend.workloadWrites)
	}
	changed = request
	changed.ID = "duplicate-retirement"
	assertStale(changed, 2)
	authority.deny = true
	if hidden, err := two.Execute(ctx, request); !errors.Is(err, ErrDenied) || hidden.ID != "" || backend.workloadWrites != 2 {
		t.Fatalf("revoked controller received retirement replay: %+v, %v", hidden, err)
	}
	authority.deny = false

	if observed, err := two.ObserveRetirement(ctx, request); !errors.Is(err, ErrUnavailable) || observed != (RetirementObservation{}) || backend.drainReads != 1 {
		t.Fatalf("command receipt proved drain before convergence: %+v, %v, drain reads %d", observed, err, backend.drainReads)
	}
	backend.drained = true
	assertDrained := func(request WorkRequest) {
		t.Helper()
		observed, err := two.ObserveRetirement(ctx, request)
		if err != nil || observed.CommandID != committed.ID || observed.RetiredAt != committed.Pair ||
			observed.ResourceVersion != backend.state.ResourceVersion || observed.MeasuredAt.IsZero() || observed.ReadAt.Before(observed.MeasuredAt) ||
			backend.workloadWrites != 2 {
			t.Fatalf("committed retirement evidence: %+v, %v, writes %d", observed, err, backend.workloadWrites)
		}
	}
	assertDrained(request)

	successor := request
	successor.Pair.Generation++
	successor.ControllerIdentity = "controller-b"
	backend.beforeDrain = func() { prepare(successor.Pair, successor.ControllerIdentity) }
	if observed, err := two.ObserveRetirement(ctx, request); !errors.Is(err, ErrUnavailable) || observed != (RetirementObservation{}) {
		t.Fatalf("journal changed during drain read: %+v, %v", observed, err)
	}
	open(successor.Pair, successor.ControllerIdentity)
	if _, err := one.ObserveRetirement(ctx, request); !errors.Is(err, ErrStale) {
		t.Fatalf("previous controller's fence remained observable: %v", err)
	}
	assertDrained(successor)
}

func testBarrierTrust(t *testing.T, targets []store.FenceTarget) BarrierTrust {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const audience, issuer, keyID = "test-audience", "fixture-owner", "key-1"
	scopes := make([]fenceproof.Scope, 0, len(targets))
	for _, target := range targets {
		scopes = append(scopes, fenceproof.Scope{Kind: target.Kind, TargetID: target.TargetID, Mechanism: installedMechanism})
	}
	signer, err := fenceproof.NewSigner(audience, issuer, keyID, private, scopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier(audience, []fenceproof.TrustedKey{{Issuer: issuer, KeyID: keyID, PublicKey: public, Scopes: scopes}})
	if err != nil {
		t.Fatal(err)
	}
	return BarrierTrust{Verifier: verifier, Signer: signer}
}

type testReservationJournal struct{ Journal }

type testSettlementJournal struct{ Journal }

func (j testSettlementJournal) CompareAndSwap(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error) {
	if command != nil && command.State != Reserved {
		return Snapshot{}, ErrUnavailable
	}
	return j.Journal.CompareAndSwap(ctx, expected, next, command)
}

func (j testReservationJournal) CompareAndSwap(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error) {
	result, err := j.Journal.CompareAndSwap(ctx, expected, next, command)
	if err == nil && command != nil && command.State == Reserved {
		return Snapshot{}, ErrUnavailable
	}
	return result, err
}

type testFenceAuthority struct {
	change           WorkloadChange
	deny             bool
	loads            int
	policyGeneration int64
	admission        func() error
}

func (a *testFenceAuthority) AuthorizeGate(context.Context, GateAction, Key, Pair, string) error {
	if a.deny {
		return ErrDenied
	}
	return nil
}

func (a *testFenceAuthority) AuthorizeBaseAdmission(ctx context.Context, key Key, pair Pair, controller string) (BaseAdmission, error) {
	if err := a.AuthorizeGate(ctx, OpenGate, key, pair, controller); err != nil {
		return BaseAdmission{}, err
	}
	if a.admission != nil {
		if err := a.admission(); err != nil {
			return BaseAdmission{}, err
		}
	}
	return BaseAdmission{Key: key, Pair: pair, ControllerIdentity: controller, PolicyGeneration: a.policyGeneration}, nil
}

func (a *testFenceAuthority) LoadChange(context.Context, Key, WorkRequest) (WorkloadChange, error) {
	a.loads++
	if a.deny {
		return WorkloadChange{}, ErrDenied
	}
	return a.change, nil
}

type testFenceBackend struct {
	state            ObjectState
	beforeRead       func()
	beforeWorkload   func()
	loseResponse     bool
	workloadAttempts int
	workloadWrites   int
}

type testRetirementBackend struct {
	testFenceBackend
	drained     bool
	drainReads  int
	beforeDrain func()
}

func (b *testRetirementBackend) ReadDrain(_ context.Context, expected ObjectState) (ObjectState, error) {
	b.drainReads++
	if !b.drained || b.state != expected {
		return ObjectState{}, ErrUnavailable
	}
	if b.beforeDrain != nil {
		hook := b.beforeDrain
		b.beforeDrain = nil
		hook()
	}
	return b.state, nil
}

func (b *testFenceBackend) Read(context.Context) (ObjectState, error) {
	if b.beforeRead != nil {
		b.beforeRead()
	}
	return b.state, nil
}

func (b *testFenceBackend) Apply(_ context.Context, plan Patch) error {
	if plan.Workload != nil {
		b.workloadAttempts++
	}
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
