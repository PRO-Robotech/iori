// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestLocalWorkloadFenceReaderPinsOpenNativeSlot(t *testing.T) {
	plan, target := workloadPlanTestQuery(t)
	query := WorkloadFenceQuery{InstallationID: "test-installation", Scope: plan.Scope, Target: target}
	for _, test := range []struct {
		name   string
		change func(*localFenceFixture, *WorkloadFenceQuery)
		calls  string
		err    error
	}{
		{name: "open slot", calls: "wal kube authorize wal "},
		{name: "foreign installation", change: func(_ *localFenceFixture, q *WorkloadFenceQuery) {
			q.InstallationID = "another-installation"
		}, err: errUnresolvedTarget},
		{name: "foreign app in the same project", change: func(_ *localFenceFixture, q *WorkloadFenceQuery) {
			q.Scope.Address.ApplicationID = "iap-00000000000000009"
		}, err: errUnresolvedTarget},
		{name: "foreign target", change: func(_ *localFenceFixture, q *WorkloadFenceQuery) {
			q.Target.TargetID = "another-workload"
		}, err: errUnresolvedTarget},
		{name: "wrong inventory", change: func(_ *localFenceFixture, q *WorkloadFenceQuery) {
			q.Scope.ProtectedTargetsDigest = "sha256:" + strings.Repeat("b", 64)
		}, calls: "wal ", err: errOwnerUnavailable},
		{name: "valid but stale revision", change: func(_ *localFenceFixture, q *WorkloadFenceQuery) {
			q.Scope.SpecRevision++
		}, calls: "wal ", err: errOwnerUnavailable},
		{name: "closed slot", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.fence.State = workloadfence.Installed
		}, calls: "wal kube authorize wal ", err: errOwnerUnavailable},
		{name: "pending command", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.fence.Pending = &workloadfence.Command{State: workloadfence.Reserved}
		}, calls: "wal ", err: errOwnerUnavailable},
		{name: "sealed fence", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.fence.Seal = &workloadfence.SealIntent{}
		}, calls: "wal ", err: errOwnerUnavailable},
		{name: "replaced Deployment", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.physical.Object.UID = "replacement"
		}, calls: "wal kube ", err: errOwnerUnavailable},
		{name: "live authorization denied", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.deny = true
		}, calls: "wal kube authorize ", err: errOwnerUnavailable},
		{name: "head changed after authorization", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.moveHead = true
		}, calls: "wal kube authorize wal ", err: errOwnerUnavailable},
		{name: "old PostgreSQL observation", change: func(f *localFenceFixture, _ *WorkloadFenceQuery) {
			f.clock = time.Now().UTC().Add(-time.Minute)
		}, calls: "wal kube authorize wal ", err: errOwnerUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, fixture := localFenceReaderFixture(t, query)
			request := query
			if test.change != nil {
				test.change(fixture, &request)
			}
			got, err := reader.ReadWorkloadFence(t.Context(), request)
			if !errors.Is(err, test.err) || fixture.calls != test.calls {
				t.Fatalf("native fence = %+v, %v, calls %q", got, err, fixture.calls)
			}
			if test.err != nil {
				if got != (WorkloadFenceObservation{}) {
					t.Fatal("rejected read yielded fence evidence")
				}
				return
			}
			if got.InventoryDigest == "" || got.SnapshotID == "" || got.MeasuredAt.IsZero() || got.ReadAt.Before(got.MeasuredAt) {
				t.Fatalf("incomplete native observation: %+v", got)
			}
		})
	}
}

func TestLocalWorkloadFenceReaderBracketsPlanApproval(t *testing.T) {
	verify := func(context.Context, *WorkloadPlan) (bool, error) { return true, nil }
	f := newMaterialOwnerFixture(t, true, verify)
	reader, native := localFenceReaderFixture(t, f.record.Selection.fenceQuery())
	approved, err := ApproveFencedWorkloadPlan(t.Context(), f.record, f.store, reader, verify)
	if err != nil || approved.ApprovedAt.IsZero() ||
		native.calls != strings.Repeat("wal kube authorize wal ", 3) || strings.Join(f.events, " ") != "put" {
		t.Fatalf("local approval = %+v, %v, fence and store calls %q, %v", approved, err, native.calls, f.events)
	}

	f.store.plan, f.events = nil, nil
	native.calls = ""
	changed := func(context.Context, *WorkloadPlan) (bool, error) {
		native.fence.Pending = &workloadfence.Command{State: workloadfence.Reserved}
		return true, nil
	}
	if _, err := ApproveFencedWorkloadPlan(t.Context(), f.record, f.store, reader, changed); !errors.Is(err, errOwnerUnavailable) ||
		f.store.plan != nil || len(f.events) != 0 || native.calls != "wal kube authorize wal wal " {
		t.Fatalf("concurrent reserved command allowed plan publication: %v, fence and store calls %q, %v", err, native.calls, f.events)
	}
}

type localFenceFixture struct {
	fenceOwnerFixture
	calls    string
	clock    time.Time
	deny     bool
	moveHead bool
}

func (f *localFenceFixture) Read(_ context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
	if key != f.fence.Key || command != "" {
		return workloadfence.Snapshot{}, workloadfence.ErrDenied
	}
	observed := f.fence
	if f.moveHead && f.calls != "" {
		observed.Sequence++
	}
	f.calls += "wal "
	return workloadfence.Snapshot{Fence: &observed, ReadAt: f.clock}, nil
}

func (f *localFenceFixture) CompareAndSwap(context.Context, int64, workloadfence.Fence, *workloadfence.Command) (workloadfence.Snapshot, error) {
	f.calls += "write "
	return workloadfence.Snapshot{}, workloadfence.ErrDenied
}

func (f *localFenceFixture) AuthorizeGate(_ context.Context, action workloadfence.GateAction, key workloadfence.Key, pair workloadfence.Pair, controller string) error {
	f.calls += "authorize "
	wantAction := workloadfence.OpenGate
	if f.fence.State == workloadfence.Installed {
		wantAction = workloadfence.PrepareGate
	}
	if f.deny || key != f.fence.Key || pair != f.fence.Pair || action != wantAction || controller != "assigned-controller" {
		return workloadfence.ErrDenied
	}
	return nil
}

type localFenceBackend struct{ fixture *localFenceFixture }

func (b localFenceBackend) Read(context.Context) (workloadfence.ObjectState, error) {
	b.fixture.calls += "kube "
	return b.fixture.physical, nil
}

func (b localFenceBackend) Apply(context.Context, workloadfence.Patch) error {
	b.fixture.calls += "patch "
	return workloadfence.ErrDenied
}

func localFenceReaderFixture(t *testing.T, query WorkloadFenceQuery) (*LocalWorkloadFenceReader, *localFenceFixture) {
	t.Helper()
	pair := workloadfence.Pair{Generation: query.Scope.AssignmentGeneration, Revision: query.Scope.SpecRevision, TargetsDigest: query.Scope.ProtectedTargetsDigest}
	key := workloadfence.Key{InstallationID: query.InstallationID, Address: query.Scope.Address, OwnerID: "owner", TargetID: query.Target.TargetID}
	object := workloadfence.Object{ClusterID: "cluster", Namespace: key.Address.AccountID,
		NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	state := workloadfence.ObjectState{Object: object, ResourceVersion: "17", Gate: "open-gate", Command: "applied-command"}
	now := time.Now().UTC()
	fixture := &localFenceFixture{clock: now, fenceOwnerFixture: fenceOwnerFixture{physical: state, fence: workloadfence.Fence{
		Pair: pair, Key: key, Object: object, Sequence: 4, Epoch: 1, State: workloadfence.Open,
		Gate: state.Gate, LastCommand: state.Command, ControllerIdentity: "assigned-controller",
		InstalledAt: now.Add(-2 * time.Minute), BarrierExpiresAt: now.Add(time.Minute), BarrierDigest: pair.TargetsDigest,
	}}}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []fenceproof.Scope{{Kind: "workloads", TargetID: key.TargetID, Mechanism: "fenced_at_owner"}}
	signer, err := fenceproof.NewSigner(key.InstallationID, "fixture-owner", "key", private, scopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier(key.InstallationID, []fenceproof.TrustedKey{{Issuer: "fixture-owner", KeyID: "key", PublicKey: public, Scopes: scopes}})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := workloadfence.NewOwner(key, object, fixture, localFenceBackend{fixture}, fixture,
		workloadfence.BarrierTrust{Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewLocalWorkloadFenceReader(owner)
	if err != nil {
		t.Fatal(err)
	}
	return reader, fixture
}
