// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestAuthorizePreparedUpdateUsesCurrentWALFence(t *testing.T) {
	for _, state := range []FenceState{Closing, Opening, Open} {
		t.Run(string(state), func(t *testing.T) {
			owner, journal, want := preparedUpdateTestFixture(t, state)
			err := owner.VerifyPreparedUpdate(t.Context(), preparedUpdateTestDispatch(t, owner, journal.head), want.Before, func(patch Patch) error {
				if !reflect.DeepEqual(patch, want) {
					t.Fatal("matcher received a patch other than the reserved effect")
				}
				if patch.Workload != nil {
					patch.Workload.Template[0] = '?'
				}
				return nil
			})
			if err != nil || journal.reads != 2 {
				t.Fatalf("verify = %v with %d journal reads", err, journal.reads)
			}
		})
	}
}

func TestAuthorizePreparedUpdateRefusesStaleEffects(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state FenceState
		edit  func(*Owner, *readOnlyUpdateJournal, *ObjectState)
	}{
		{"other native slot", Closing, func(_ *Owner, _ *readOnlyUpdateJournal, before *ObjectState) { before.Object.UID = "another-slot" }},
		{"old storage version", Opening, func(_ *Owner, _ *readOnlyUpdateJournal, before *ObjectState) {
			before.ResourceVersion = "other-version"
		}},
		{"missing seal", Opening, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) { j.head.Seal = nil }},
		{"different intended gate", Closing, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) { j.head.Seal.Patch.Gate = "closed-other" }},
		{"expired barrier", Opening, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) {
			j.head.BarrierExpiresAt = time.Now().Add(-time.Minute)
		}},
		{"revoked gate authority", Closing, func(o *Owner, _ *readOnlyUpdateJournal, _ *ObjectState) {
			o.authority.(*testFenceAuthority).deny = true
		}},
		{"revoked base authority", Open, func(o *Owner, _ *readOnlyUpdateJournal, _ *ObjectState) {
			o.authority.(*testFenceAuthority).deny = true
		}},
		{"different base authority", Open, func(o *Owner, _ *readOnlyUpdateJournal, _ *ObjectState) {
			o.authority.(*testFenceAuthority).policyGeneration++
		}},
		{"WAL unavailable", Open, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) { j.err = ErrUnavailable }},
		{"stopped command", Open, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) { j.head.Pending.State = Stopped }},
		{"corrupt reservation", Open, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) {
			j.head.Pending.ChangeDigest = j.head.BarrierDigest
		}},
		{"head changed after authority", Open, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) {
			j.beforeRead = func(reads int) {
				if reads == 2 {
					j.head.Sequence++
					j.head.Pending = nil
				}
			}
		}},
		{"prepared effect changed at the same sequence", Closing, func(_ *Owner, j *readOnlyUpdateJournal, _ *ObjectState) {
			j.beforeRead = func(reads int) {
				if reads == 2 {
					seal := *j.head.Seal
					seal.Patch.Before.ResourceVersion = "replacement"
					j.head.Seal = &seal
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, journal, patch := preparedUpdateTestFixture(t, tc.state)
			before := patch.Before
			tc.edit(owner, journal, &before)
			if err := owner.VerifyPreparedUpdate(t.Context(), preparedUpdateTestDispatch(t, owner, journal.head), before, func(Patch) error { return nil }); err == nil {
				t.Fatal("admitted an unbound native effect")
			}
		})
	}
}

func TestAuthorizePreparedUpdatePropagatesNativeMismatch(t *testing.T) {
	owner, journal, patch := preparedUpdateTestFixture(t, Open)
	if err := owner.VerifyPreparedUpdate(t.Context(), t.Context(), patch.Before, func(Patch) error {
		return ErrDenied
	}); !errors.Is(err, ErrDenied) || journal.reads != 1 {
		t.Fatalf("verify mismatch = %v with %d journal reads", err, journal.reads)
	}
}

func TestAdvanceGateAdmissionFinishesSupersededClose(t *testing.T) {
	owner, previous, patch := preparedUpdateTestFixture(t, Closing)
	previous.head.InstalledAt, previous.head.BarrierExpiresAt = time.Time{}, time.Time{}
	previous.head.BarrierDigest = ""
	patch.Before.ResourceVersion = "17"
	previous.head.Seal = &SealIntent{Patch: patch}
	owner.journal = &routedTestJournal{head: &previous.head}
	desired := previous.head.Pair
	desired.Generation++
	const controller = "current-controller"
	authority := &preparedCloseAuthority{key: owner.key, pair: desired, controller: controller}
	owner.authority = authority
	backend := &testFenceBackend{state: patch.Before}
	owner.backend = admittedCloseBackend{Backend: backend, verify: func(dispatch context.Context, candidate Patch) error {
		return owner.VerifyPreparedUpdate(t.Context(), dispatch, candidate.Before, func(prepared Patch) error {
			if !reflect.DeepEqual(prepared, patch) || !reflect.DeepEqual(candidate, patch) {
				t.Fatal("the current assignment changed the previous fence's exact seal")
			}
			return nil
		})
	}}
	installed, err := owner.AdvanceGate(t.Context(), controller, desired)
	if err != nil || installed.Fence == nil || installed.Fence.State != Installed || installed.Fence.Pair != previous.head.Pair ||
		backend.state.Gate != patch.Gate || authority.checks != 2 {
		t.Fatalf("superseded close was not settled with fresh current authority: %v, authorizations %d", err, authority.checks)
	}
}

func TestPreparedUpdateCannotBorrowClosingAuthority(t *testing.T) {
	for _, mode := range []string{"absent", "other owner", "other writer on same generation", "stale revision", "opening", "open"} {
		t.Run(mode, func(t *testing.T) {
			state := Closing
			if mode == "opening" {
				state = Opening
			}
			if mode == "open" {
				state = Open
			}
			owner, journal, patch := preparedUpdateTestFixture(t, state)
			writer, pair, identity := owner, journal.head.Pair, journal.head.ControllerIdentity
			switch mode {
			case "other owner":
				writer, _, _ = preparedUpdateTestFixture(t, Closing)
			case "other writer on same generation":
				identity = "replacement"
			case "stale revision":
				pair.Revision--
			}
			dispatch := t.Context()
			if mode != "absent" {
				dispatch = writer.closingDispatchContext(dispatch, pair, identity)
			}
			err := owner.VerifyPreparedUpdate(t.Context(), dispatch, patch.Before, func(Patch) error {
				t.Fatal("unbound close reached the native matcher")
				return nil
			})
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("verify = %v", err)
			}
		})
	}
}

func preparedUpdateTestDispatch(t *testing.T, owner *Owner, fence Fence) context.Context {
	t.Helper()
	if fence.State == Closing {
		return owner.closingDispatchContext(t.Context(), fence.Pair, fence.ControllerIdentity)
	}
	return t.Context()
}

type preparedCloseAuthority struct {
	Authority
	key        Key
	pair       Pair
	controller string
	checks     int
}

func (a *preparedCloseAuthority) AuthorizeGate(_ context.Context, action GateAction, key Key, pair Pair, controller string) error {
	a.checks++
	if action != PrepareGate || key != a.key || pair != a.pair || controller != a.controller {
		return ErrDenied
	}
	return nil
}

type admittedCloseBackend struct {
	Backend
	verify func(context.Context, Patch) error
}

func (b admittedCloseBackend) Apply(ctx context.Context, patch Patch) error {
	if err := b.verify(ctx, patch); err != nil {
		return err
	}
	return b.Backend.Apply(ctx, patch)
}

func preparedUpdateTestFixture(t *testing.T, state FenceState) (*Owner, *readOnlyUpdateJournal, Patch) {
	t.Helper()
	key := Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-11111111111111111", EnvironmentID: "ien-11111111111111111",
	}}
	object := Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: key.Address.EnvironmentID, UID: "deployment-uid"}
	now := time.Now().UTC()
	pair := Pair{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)}
	barrier := "sha256:" + strings.Repeat("b", 64)
	head := Fence{Key: key, Object: object, Pair: pair, Epoch: 1, Sequence: 5, State: state, ControllerIdentity: "controller",
		LastCommand: emptyCommand, InstalledAt: now.Add(-time.Minute), BarrierDigest: barrier, BarrierExpiresAt: now.Add(time.Minute)}
	patch := Patch{Before: ObjectState{Object: object, ResourceVersion: "reserved-rv", Command: emptyCommand}, Command: emptyCommand}
	switch state {
	case Closing:
		head.Gate = bootstrapGate
	case Opening:
		head.Gate = "closed-" + strings.Repeat("c", 64)
	case Open:
		head.Gate = "open-" + strings.Repeat("d", 64)
	}
	patch.Before.Gate = head.Gate
	if state == Open || state == Opening {
		head.BaseAdmission = &BaseAdmission{Key: key, Pair: pair, ControllerIdentity: head.ControllerIdentity}
	}
	if state == Open {
		change, digest, err := NormalizeChange(WorkloadChange{Replicas: 2, Template: json.RawMessage(`{"spec":{"containers":[{"name":"app","image":"registry.example/app"}]}}`)})
		if err != nil {
			t.Fatal(err)
		}
		request := WorkRequest{ID: "command-one", ComponentID: "web", ControllerIdentity: head.ControllerIdentity, Pair: pair, ChangeDigest: digest}
		patch.Gate, patch.Command, patch.Workload = head.Gate, commandMarker(key, request, nil), &change
		intent, err := commandIntentDigest(patch, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		head.Pending = &Command{ID: request.ID, ComponentID: request.ComponentID, ControllerIdentity: head.ControllerIdentity,
			Pair: pair, Patch: patch, State: Reserved, ChangeDigest: digest, IntentDigest: intent}
	} else {
		patch.Gate = gateMarker(head)
		head.Seal = &SealIntent{Patch: patch}
	}
	journal := &readOnlyUpdateJournal{head: head, readAt: now}
	return &Owner{key: key, object: object, journal: journal, authority: &testFenceAuthority{}}, journal, patch
}

type readOnlyUpdateJournal struct {
	Journal
	head       Fence
	readAt     time.Time
	reads      int
	err        error
	beforeRead func(int)
}

func (j *readOnlyUpdateJournal) Read(_ context.Context, _ Key, _ string) (Snapshot, error) {
	j.reads++
	if j.beforeRead != nil {
		j.beforeRead(j.reads)
	}
	current := j.head
	return Snapshot{Fence: &current, ReadAt: j.readAt}, j.err
}
