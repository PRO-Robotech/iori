// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestPriorPoolResolutionPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	fixture := func(t *testing.T, name string) (*rolloutSlotsFixture, int64) {
		t.Helper()
		f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("prior-pool-"+name))
		f.enable(t)
		return f, f.seed(t)
	}

	t.Run("old applied receipt survives lost acknowledgement and later controller", func(t *testing.T) {
		f, edge := fixture(t, "applied")
		ctx := t.Context()
		prior := f.fence
		held := routeLedgerAdmitForTest(t, f.traffic, f.scope, prior, "in-flight-a", f.backends[0])
		command := f.poolCommand(t, "earlier-pool-b", edge, 1)
		intent := priorPoolTestIntent(t, f.scope, prior, command)
		f.declare = func(context.Context, DeclarationIntent) error {
			f.wal.denyConfirm.Store(true)
			return nil
		}
		applied, err := f.owner.ChangeVerifiedPool(ctx, prior, command)
		f.wal.denyConfirm.Store(false)
		f.declare = nil
		if !errors.Is(err, ErrUnavailable) || applied != 0 {
			t.Fatalf("published without WAL confirmation: %d, %v", applied, err)
		}
		current := prior
		current.Generation, current.Revision, current.ControllerID = 2, 3, "controller-b"
		targets, digest, valid := store.CanonicalFenceTargets(append(f.assignment.targets,
			store.FenceTarget{Kind: "workloads", TargetID: "additional-evidence"}))
		if !valid {
			t.Fatal("invalid successor inventory")
		}
		f.assignment.targets, current.TargetsDigest = targets, digest
		owner := priorPoolTestOwner(t, f, current)
		activateRouteLedgerForTest(t, f.traffic, f.scope, current)
		if err := f.traffic.Finish(ctx, f.scope, held); err != nil {
			t.Fatal(err)
		}
		f.observe = func(context.Context, *PoolEvidence) error {
			t.Fatal("historical receipt resolution called the workload authority")
			return ErrUnavailable
		}
		f.wal.denyConfirm.Store(true)
		if got, err := owner.ResolvePriorPoolPublication(ctx, current, prior, command, intent); got != (PoolResolution{}) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("returned an unconfirmed receipt: %+v, %v", got, err)
		}
		f.wal.denyConfirm.Store(false)
		result, err := owner.ResolvePriorPoolPublication(ctx, current, prior, command, intent)
		if err != nil || result != (PoolResolution{State: PoolApplied, CommandID: command.CommandID, IntentDigest: intent, EdgeVersion: edge + 1}) {
			t.Fatalf("did not recover the original receipt edge after handoff: %+v, %v", result, err)
		}
		snapshot := routeLedgerSnapshotForTest(t, f.traffic, f.scope)
		if snapshot.EdgeVersion != edge+2 {
			t.Fatalf("historical resolution moved the live edge: %+v", snapshot)
		}
		checkRouteLedgerDestinations(t, snapshot, Destination{Backend: f.backends[1], Accepting: true})

		foreign := f.scope
		foreign.RouteVersion = "v2"
		wrongController := prior
		wrongController.ControllerID = "other-controller"
		wrongEdge := command
		wrongEdge.ExpectedEdgeVersion++
		for _, test := range []struct {
			name    string
			prior   Fence
			command VerifiedPoolCommand
			intent  string
		}{
			{"foreign scope", prior, command, priorPoolTestIntent(t, foreign, prior, command)},
			{"different historical controller", wrongController, command, priorPoolTestIntent(t, f.scope, wrongController, command)},
			{"different frozen edge", prior, wrongEdge, priorPoolTestIntent(t, f.scope, prior, wrongEdge)},
		} {
			t.Run(test.name, func(t *testing.T) {
				if got, err := owner.ResolvePriorPoolPublication(t.Context(), current, test.prior, test.command, test.intent); got != (PoolResolution{}) || !errors.Is(err, ErrConflict) {
					t.Fatalf("mismatched request disclosed a receipt: %+v, %v", got, err)
				}
			})
		}
		uninstalled := current
		uninstalled.Revision++
		if got, err := owner.ResolvePriorPoolPublication(ctx, uninstalled, prior, command, intent); got != (PoolResolution{}) || !errors.Is(err, ErrStale) {
			t.Fatalf("uninstalled current pair received a receipt: %+v, %v", got, err)
		}
		f.assignment.active = false
		if got, err := owner.ResolvePriorPoolPublication(ctx, current, prior, command, intent); got != (PoolResolution{}) || !errors.Is(err, ErrStale) {
			t.Fatalf("inactive assignment received a receipt: %+v, %v", got, err)
		}
	})

	t.Run("same controller later revision reports original expiry", func(t *testing.T) {
		f, edge := fixture(t, "expired")
		prior := f.fence
		command := f.poolCommand(t, "already-expired", edge, 1)
		command.Selection.ObservedAt = command.Selection.ObservedAt.Add(-time.Minute)
		intent := priorPoolTestIntent(t, f.scope, prior, command)
		sealed, err := f.owner.ResolvePoolPublication(t.Context(), prior, command, intent)
		if err != nil || sealed.State != PoolExpiredUnapplied {
			t.Fatalf("seal predecessor: %+v, %v", sealed, err)
		}
		current := prior
		current.Revision++
		owner := priorPoolTestOwner(t, f, current)
		activateRouteLedgerForTest(t, f.traffic, f.scope, current)
		if got, err := owner.ResolvePriorPoolPublication(t.Context(), current, prior, command, intent); got != sealed || err != nil {
			t.Fatalf("historical expiry was changed: %+v, %v", got, err)
		}
	})

	t.Run("new open fence excludes an in-flight old CAS without recording an expiry", func(t *testing.T) {
		f, edge := fixture(t, "absent")
		prior := f.fence
		command := f.poolCommand(t, "prior-in-flight", edge, 1)
		intent := priorPoolTestIntent(t, f.scope, prior, command)
		ctx, cancel := context.WithDeadline(t.Context(), command.Selection.ObservedAt.Add(PoolObservationLifetime))
		observing, resume := make(chan struct{}), make(chan struct{})
		deferred := make(chan error, 1)
		done := make(chan struct{})
		defer func() {
			cancel()
			<-done
		}()
		f.observe = func(ctx context.Context, _ *PoolEvidence) error {
			close(observing)
			select {
			case <-resume:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		go func() {
			defer close(done)
			_, err := f.owner.ChangeVerifiedPool(ctx, prior, command)
			deferred <- err
		}()
		select {
		case <-observing:
		case err := <-deferred:
			t.Fatalf("old publisher failed before its final CAS: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		current := prior
		current.Generation, current.ControllerID = 2, "controller-b"
		owner := priorPoolTestOwner(t, f, current)
		if _, err := owner.Close(ctx, current); err != nil {
			t.Fatal(err)
		}
		if got, err := owner.ResolvePriorPoolPublication(ctx, current, prior, command, intent); got != (PoolResolution{}) || !errors.Is(err, ErrStale) {
			t.Fatalf("closed fence authorized resolution: %+v, %v", got, err)
		}
		if _, err := f.traffic.OpenFence(ctx, f.scope, current, routeLedgerTestPermit(f.scope, current)); err != nil {
			t.Fatal(err)
		}
		f.wal.denyConfirm.Store(true)
		if got, err := owner.ResolvePriorPoolPublication(ctx, current, prior, command, intent); got != (PoolResolution{}) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unconfirmed absence escaped the owner: %+v, %v", got, err)
		}
		f.wal.denyConfirm.Store(false)
		resolved, err := owner.ResolvePriorPoolPublication(ctx, current, prior, command, intent)
		close(resume)
		if err != nil || resolved != (PoolResolution{State: PoolFencedUnapplied, CommandID: command.CommandID, IntentDigest: intent}) {
			t.Fatalf("new fence failed to exclude the old exact command: %+v, %v", resolved, err)
		}
		select {
		case err := <-deferred:
			if !errors.Is(err, ErrStale) {
				t.Fatalf("older authorized request crossed the new fence during its final CAS: %v", err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if got, err := f.owner.ChangeVerifiedPool(ctx, prior, command); got != 0 || !errors.Is(err, ErrStale) {
			t.Fatalf("old request replay returned %d, %v", got, err)
		}
		f.assertNoPublication(t, command)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[0], Accepting: true})
	})
}

func TestPriorPoolResolutionRequiresStrictPredecessor(t *testing.T) {
	current := Fence{Generation: 3, Revision: 4, ControllerID: "controller-current", TargetsDigest: routeLedgerTestDigest("a")}
	scope := routeLedgerTestScope("non-predecessor")
	owner := &FenceOwner{config: FenceOwnerConfig{Scope: scope, ControllerID: current.ControllerID}}
	command := VerifiedPoolCommand{CommandID: "older-pool", ExpectedEdgeVersion: 2,
		Selection: PoolSelection{InstanceIDs: []string{"older-pod"}, ObservedAt: time.Now().UTC().Truncate(time.Millisecond)}}
	for _, test := range []struct {
		name  string
		prior Fence
	}{
		{"same fence", current},
		{"future generation", Fence{Generation: 4, Revision: 4, ControllerID: "controller-next", TargetsDigest: current.TargetsDigest}},
		{"future revision", Fence{Generation: 2, Revision: 5, ControllerID: "controller-earlier", TargetsDigest: current.TargetsDigest}},
		{"different controller in same generation", Fence{Generation: 3, Revision: 3, ControllerID: "other-controller", TargetsDigest: current.TargetsDigest}},
		{"different inventory in same generation", Fence{Generation: 3, Revision: 3, ControllerID: current.ControllerID, TargetsDigest: routeLedgerTestDigest("b")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			intent := priorPoolTestIntent(t, scope, test.prior, command)
			if got, err := owner.ResolvePriorPoolPublication(t.Context(), current, test.prior, command, intent); got != (PoolResolution{}) || !errors.Is(err, ErrStale) {
				t.Fatalf("non-predecessor received a resolution: %+v, %v", got, err)
			}
		})
	}
}

func priorPoolTestIntent(t *testing.T, scope Scope, prior Fence, command VerifiedPoolCommand) string {
	t.Helper()
	intent, err := VerifiedPoolIntentDigest(scope, prior, command)
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func priorPoolTestOwner(t *testing.T, f *rolloutSlotsFixture, current Fence) *FenceOwner {
	t.Helper()
	f.assignment.current = current
	config := f.replica.config
	config.ControllerID = current.ControllerID
	owner, err := NewFenceOwner(f.replica.ledger, config)
	if err != nil {
		t.Fatal(err)
	}
	return owner
}
