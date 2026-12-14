// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRouteRolloutSlotsPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	fixture := func(t *testing.T, name string) *rolloutSlotsFixture {
		t.Helper()
		f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("rollout-"+name))
		f.enable(t)
		return f
	}
	t.Run("configured slots require enrollment before publication", func(t *testing.T) {
		f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("rollout-before-enrollment"))
		command := f.poolCommand(t, "initial-a", 1, 0)
		f.sampled[command.Selection.ObservedAt] = 1
		f.rejectPublication(t, command, ErrConflict)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope))
		f.enable(t)
		f.apply(t, 0, "install-a", 0)
		f.publish(t, f.poolCommand(t, command.CommandID, 1, 0))
	})

	t.Run("checked enrollment rejects a miswired physical owner before registration", func(t *testing.T) {
		f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("rollout-checked-enrollment"))
		ctx := t.Context()
		miswiredConfig := f.owner.config
		miswiredSlots := f.slots
		miswiredSlots[1].DeploymentUID += "-replacement"
		miswiredConfig.RolloutSlots = miswiredSlots[:]
		miswired, err := NewFenceOwner(f.owner.ledger, miswiredConfig)
		if err != nil {
			t.Fatal(err)
		}
		assertSlotCount := func(want int) {
			t.Helper()
			var count int
			if err := admin.QueryRow(ctx, `SELECT count(*) FROM ONLY iori_route.rollout_slots WHERE scope_key = $1`, f.scopeKey).Scan(&count); err != nil || count != want {
				t.Fatalf("durable slots = %d, %v, want %d", count, err, want)
			}
		}
		if err := miswired.EnableRolloutSlotsChecked(ctx, f.fence, f.scope, f.slots[:]); !errors.Is(err, ErrConflict) {
			t.Fatalf("accepted different Deployment UID on the same protected target: %v", err)
		}
		assertSlotCount(0)
		wrongRoute := f.scope
		wrongRoute.RouteVersion += "-wrong"
		if err := f.owner.EnableRolloutSlotsChecked(ctx, f.fence, wrongRoute, f.slots[:]); !errors.Is(err, ErrConflict) {
			t.Fatalf("accepted different route version on the same protected target: %v", err)
		}
		assertSlotCount(0)
		for range 2 {
			if err := f.owner.EnableRolloutSlotsChecked(ctx, f.fence, f.scope, f.slots[:]); err != nil {
				t.Fatal(err)
			}
			assertSlotCount(2)
		}
		if err := f.owner.EnableRolloutSlotsChecked(ctx, f.fence, f.scope, miswiredSlots[:]); !errors.Is(err, ErrConflict) {
			t.Fatalf("idempotent enrollment bypassed the expected pins: %v", err)
		}
		assertSlotCount(2)
	})

	t.Run("deactivation cannot qualify the slot for another publication", func(t *testing.T) {
		f := fixture(t, "deactivated-slot")
		version := f.seed(t)
		ctx := t.Context()
		before, err := f.owner.ReadSlotProgress(ctx, f.fence, f.slots[0].TargetID)
		if err != nil || before.Result != SlotApplied || before.Edit == nil || before.SettledAt == nil {
			t.Fatalf("initial applied slot: %+v, %v", before, err)
		}
		// Give the existing table the result constraint installed before this
		// rollout version, while retaining both real applied slot records.
		routeLedgerTestExec(t, admin, `ALTER TABLE iori_route.rollout_slots
			DROP CONSTRAINT rollout_slots_result_values,
			ADD CONSTRAINT rollout_slots_result_check CHECK (result IN ('applied', 'stopped'))`)
		migration, err := os.ReadFile("../../deploy/postgresql/20261205170000_route_ledger.sql")
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			routeLedgerTestExec(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
		}
		after, err := f.owner.ReadSlotProgress(ctx, f.fence, f.slots[0].TargetID)
		if err != nil || after.Result != before.Result || after.Edit == nil || *after.Edit != *before.Edit ||
			after.SettledAt == nil || !after.SettledAt.Equal(*before.SettledAt) {
			t.Fatalf("contract upgrade changed the existing applied slot: %+v, %v", after, err)
		}

		version = f.publish(t, f.poolCommand(t, "select-b", version, 1))
		edit := f.reserve(t, f.change(0, "deactivate-a", 1))
		f.settlement = func(_ context.Context, scope Scope, reserved SlotEdit) (SlotEditResult, error) {
			if scope != f.scope || reserved != edit {
				return "", ErrInvalid
			}
			return SlotDeactivated, nil
		}
		if err := f.owner.SettleSlotEdit(ctx, f.fence, edit); err != nil {
			t.Fatal(err)
		}
		progress, err := f.replica.ReadSlotProgress(ctx, f.fence, edit.Slot.TargetID)
		if err != nil || progress.Result != SlotDeactivated || progress.Edit == nil || *progress.Edit != edit || progress.SettledAt == nil {
			t.Fatalf("deactivated slot: %+v, %v", progress, err)
		}
		if got, err := f.replica.ReadAppliedSlot(ctx, f.fence, edit.Slot.TargetID); !errors.Is(err, ErrStale) || got != (SlotEdit{}) {
			t.Fatalf("deactivated slot returned an applied edit: %+v, %v", got, err)
		}

		// Even a matching fresh readback for the exact epoch and Deployment
		// cannot publish the deactivated slot. Exercise Go and SQL separately.
		f.epochs[0] = edit.Epoch
		command := f.poolCommand(t, "injected-a", version, 0)
		f.rejectPublication(t, command, ErrStale)
		evidence, err := f.readback(ctx, PoolQuery{Scope: f.scope, Fence: f.fence, Selection: command.Selection})
		if err != nil || evidence.SlotEpoch != edit.Epoch || !evidence.ValidFrom.After(*progress.SettledAt) {
			t.Fatalf("injected readback failed the otherwise exact inputs: %+v, %v", evidence, err)
		}
		tx, err := f.traffic.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `INSERT INTO iori_route.commands (scope_key, command_id, intent_digest, edge_version, workload_provenance)
			VALUES ($1, $2, $3, $4, $5)`, f.scopeKey, command.CommandID, routeLedgerTestDigest("d"), version+1, evidence); err != nil {
			t.Fatalf("exact injected SQL provenance could not reach the pool guard: %v", err)
		}
		_, err = tx.Exec(ctx, `UPDATE ONLY iori_route.routes SET pool = $2, edge_version = $3, pool_command_id = $4 WHERE scope_key = $1`,
			f.scopeKey, []Backend{f.backends[0]}, version+1, command.CommandID)
		var rejected *pgconn.PgError
		if !errors.As(err, &rejected) || rejected.Code != "23514" || rejected.Message != "route pool requires provenance from the settled rollout slot" {
			t.Fatalf("SQL publication against a deactivated slot: %v", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		f.assertNoPublication(t, command)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[1], Accepting: true})
		f.settlement = nil
		f.apply(t, 0, "install-new-a", edit.Epoch)
		f.publish(t, f.poolCommand(t, "select-new-a", version, 0))
	})

	t.Run("publication wins the route lock", func(t *testing.T) {
		f := fixture(t, "publication-wins")
		version := f.seed(t)
		command := f.poolCommand(t, "select-b", version, 1)
		ctx, cancel := context.WithDeadline(t.Context(), command.Selection.ObservedAt.Add(PoolObservationLifetime))
		defer cancel()
		blocker, lockerPID := lockRolloutTable(t, ctx, admin, "commands")
		publication := startRolloutPublication(ctx, f.owner, f.fence, command)
		publicationPID := waitForSnapshotTestLock(t, ctx, admin, config.ConnConfig.User, lockerPID)
		reservation := startRolloutReservation(ctx, f.replica, f.fence, f.change(1, "edit-b", 1))
		waitForSnapshotTestLock(t, ctx, admin, config.ConnConfig.User, publicationPID)
		if err := blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if result := <-publication; result.err != nil || result.version != version+1 {
			t.Fatalf("publication with the lock returned %+v", result)
		}
		if result := <-reservation; !errors.Is(result.err, ErrConflict) || result.edit != (SlotEdit{}) {
			t.Fatalf("reservation of the newly accepting slot returned %+v", result)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[1], Accepting: true})
		f.publish(t, f.poolCommand(t, "select-a", version+1, 0))
		f.reserve(t, f.change(1, "edit-b", 1))
	})

	t.Run("reservation wins the route lock during readback", func(t *testing.T) {
		f := fixture(t, "reservation-wins")
		version := f.seed(t)
		command := f.poolCommand(t, "select-b", version, 1)
		ctx, cancel := context.WithDeadline(t.Context(), command.Selection.ObservedAt.Add(PoolObservationLifetime))
		defer cancel()
		observed, resume := make(chan struct{}), make(chan struct{})
		f.observe = func(ctx context.Context, _ *PoolEvidence) error {
			close(observed)
			select {
			case <-resume:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		publication := startRolloutPublication(ctx, f.owner, f.fence, command)
		select {
		case <-observed:
		case result := <-publication:
			t.Fatalf("publication failed before reaching readback: %+v", result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		blocker, lockerPID := lockRolloutTable(t, ctx, admin, "rollout_slots")
		reservation := startRolloutReservation(ctx, f.replica, f.fence, f.change(1, "edit-b", 1))
		reservationPID := waitForSnapshotTestLock(t, ctx, admin, config.ConnConfig.User, lockerPID)
		close(resume)
		waitForSnapshotTestLock(t, ctx, admin, config.ConnConfig.User, reservationPID)
		if err := blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if result := <-reservation; result.err != nil || result.edit.Epoch != 2 {
			t.Fatalf("reservation with the lock returned %+v", result)
		}
		if result := <-publication; !errors.Is(result.err, ErrConflict) || result.version != 0 {
			t.Fatalf("publication of the pending slot returned %+v", result)
		}
		f.assertNoPublication(t, command)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[0], Accepting: true})
	})

	t.Run("uncertain settlement retains the edit and old observations expire", func(t *testing.T) {
		f := fixture(t, "uncertain-settlement")
		version := f.seed(t)
		earlier := f.poolCommand(t, "observed-before-edit", version, 1)
		edit := f.reserve(t, f.change(1, "edit-b", 1))
		f.settlement = func(context.Context, Scope, SlotEdit) (SlotEditResult, error) { return "", ErrUnavailable }
		if err := f.replica.SettleSlotEdit(t.Context(), f.fence, edit); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unconfirmed settlement returned %v", err)
		}
		f.rejectPublication(t, earlier, ErrConflict)
		held := routeLedgerAdmitForTest(t, f.traffic, f.scope, f.fence, "keep-serving", f.backends[0])
		if err := f.traffic.Finish(t.Context(), f.scope, held); err != nil {
			t.Fatal(err)
		}
		f.settlement = nil
		f.settle(t, 1, edit)
		f.rejectReservation(t, edit.Change, ErrStale)
		f.rejectPublication(t, earlier, ErrStale)
		fresh := f.poolCommand(t, "observed-after-edit", version, 1)
		f.observe = func(_ context.Context, evidence *PoolEvidence) error {
			evidence.SlotEpoch--
			return nil
		}
		f.rejectPublication(t, fresh, ErrStale)
		f.observe = func(_ context.Context, evidence *PoolEvidence) error {
			evidence.ValidFrom = earlier.Selection.ObservedAt
			return nil
		}
		f.rejectPublication(t, fresh, ErrStale)
		f.observe = nil
		f.publish(t, fresh)
	})

	t.Run("accepting and draining slots cannot be edited", func(t *testing.T) {
		f := fixture(t, "draining")
		read := func(edge int64, command string, accepting int, aInFlight, aEpoch int64) RolloutProgress {
			t.Helper()
			got, err := f.replica.ReadRolloutProgress(t.Context(), f.fence)
			if err != nil || got.Fence != f.fence || !got.Open || got.EdgeVersion != edge || got.PoolCommandID != command ||
				len(got.Slots) != 2 || got.Slots[0].DeploymentSlot != f.slots[0] || got.Slots[1].DeploymentSlot != f.slots[1] ||
				got.Slots[0].Accepting != (accepting == 0) || got.Slots[1].Accepting != (accepting == 1) ||
				got.Slots[0].InFlight != aInFlight || got.Slots[1].InFlight != 0 || got.Slots[0].Epoch != aEpoch {
				t.Fatalf("unexpected rollout progress: %+v, %v", got, err)
			}
			return got
		}
		read(1, "", -1, 0, 0)
		version := f.seed(t)
		read(version, "initial-a", 0, 0, 1)
		change := f.change(0, "edit-a", 1)
		f.rejectReservation(t, change, ErrConflict)
		first := routeLedgerAdmitForTest(t, f.traffic, f.scope, f.fence, "first-a", f.backends[0])
		last := routeLedgerAdmitForTest(t, f.traffic, f.scope, f.fence, "last-a", f.backends[0])
		read(version, "initial-a", 0, 2, 1)
		switched := f.publish(t, f.poolCommand(t, "select-b", version, 1))
		read(switched, "select-b", 1, 2, 1)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope),
			Destination{Backend: f.backends[0], InFlight: 2}, Destination{Backend: f.backends[1], Accepting: true})
		f.rejectReservation(t, change, ErrConflict)
		if err := f.traffic.Finish(t.Context(), f.scope, first); err != nil {
			t.Fatal(err)
		}
		read(switched, "select-b", 1, 1, 1)
		f.rejectReservation(t, change, ErrConflict)
		if err := f.traffic.Finish(t.Context(), f.scope, last); err != nil {
			t.Fatal(err)
		}
		read(switched+1, "select-b", 1, 0, 1)
		edit := f.reserve(t, change)
		got := read(switched+1, "select-b", 1, 0, 2)
		if got.Slots[0].Edit == nil || *got.Slots[0].Edit != edit || got.Slots[0].Result != "" {
			t.Fatalf("unsettled write not visible in drained slot: %+v", got.Slots[0])
		}
		stale := f.fence
		stale.ControllerID = "former-controller"
		if got, err := f.replica.ReadRolloutProgress(t.Context(), stale); !errors.Is(err, ErrStale) || got.Slots != nil {
			t.Fatalf("former controller received rollout progress: %+v, %v", got, err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[1], Accepting: true})
	})

	t.Run("rollout inspection does not lock traffic while authorization waits", func(t *testing.T) {
		f := fixture(t, "poll-during-traffic")
		version := f.seed(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		entered, resume := make(chan struct{}), make(chan struct{})
		upstream := f.replica.config.Authority
		f.replica.config.Authority = testRolloutFenceAuthority(func(ctx context.Context, scope Scope, fence Fence, preparing bool) ([]store.FenceTarget, error) {
			close(entered)
			select {
			case <-resume:
				return upstream.AuthorizeRouteFence(ctx, scope, fence, preparing)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		type result struct {
			progress RolloutProgress
			err      error
		}
		done := make(chan result, 1)
		go func() {
			progress, err := f.replica.ReadRolloutProgress(ctx, f.fence)
			done <- result{progress, err}
		}()
		select {
		case <-entered:
		case got := <-done:
			t.Fatalf("rollout inspection terminated before authorization: %+v", got)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		admitCtx, cancelAdmit := context.WithTimeout(ctx, time.Second)
		defer cancelAdmit()
		claim, err := f.traffic.Admit(admitCtx, f.scope, "during-read")
		if err != nil || claim.Backend != f.backends[0] {
			t.Fatalf("active route did not admit while rollout inspection waited: %v", err)
		}
		close(resume)
		got := <-done
		if got.err != nil || got.progress.EdgeVersion != version || len(got.progress.Slots) != 2 || got.progress.Slots[0].InFlight != 0 {
			t.Fatalf("rollout snapshot was affected by later traffic: %+v", got)
		}
		f.replica.config.Authority = upstream
		given, err := f.replica.ReadRolloutProgress(ctx, f.fence)
		if err != nil || len(given.Slots) != 2 || given.Slots[0].InFlight != 1 {
			t.Fatalf("next snapshot did not observe admitted traffic: %+v, %v", given, err)
		}
		if err := f.traffic.Finish(ctx, f.scope, claim); err != nil {
			t.Fatal(err)
		}
		f.wal.denyConfirm.Store(true)
		given, err = f.replica.ReadRolloutProgress(ctx, f.fence)
		if !errors.Is(err, ErrUnavailable) || given.Slots != nil {
			t.Fatalf("unconfirmed WAL snapshot exposed rollout progress: %+v, %v", given, err)
		}
		f.wal.denyConfirm.Store(false)
	})

	t.Run("scope isolation and legacy route mutations", func(t *testing.T) {
		f := fixture(t, "scope")
		version := f.seed(t)
		edit := f.reserve(t, f.change(1, "edit-b", 1))
		foreignScope := f.scope
		foreignScope.Address.EnvironmentID = "ien-00000000000000022"
		foreign := newRolloutSlotsFixture(t, admin, config, foreignScope)
		foreign.enable(t)
		foreignVersion := foreign.seed(t)
		command := foreign.poolCommand(t, "select-b", foreignVersion, 1)
		foreign.observe = func(_ context.Context, evidence *PoolEvidence) error {
			evidence.WorkloadUID = edit.Slot.DeploymentUID
			return nil
		}
		foreign.rejectPublication(t, command, ErrConflict)
		foreign.observe = nil
		foreign.publish(t, command)
		ctx := t.Context()
		for _, legacy := range []struct {
			id   string
			pool []Backend
		}{
			{id: "legacy-switch", pool: []Backend{f.backends[1]}},
			{id: "legacy-empty", pool: []Backend{}},
		} {
			if got, err := f.traffic.SwitchPool(ctx, f.scope, f.fence, version, legacy.id, legacy.pool); got != 0 || !errors.Is(err, ErrConflict) {
				t.Fatalf("unverified switch on the guarded route returned %d, %v", got, err)
			}
			f.assertNoPublication(t, VerifiedPoolCommand{CommandID: legacy.id, ExpectedEdgeVersion: version})
		}
		legacyUpdate := func(scope Scope, backend Backend) error {
			_, err := transact(ctx, f.traffic, scope, func(tx pgx.Tx, key routeKey) (struct{}, error) {
				_, err := tx.Exec(ctx, `UPDATE ONLY iori_route.routes SET pool = $2, edge_version = edge_version + 1 WHERE scope_key = $1`, key.id, []Backend{backend})
				return struct{}{}, err
			})
			return err
		}
		if err := legacyUpdate(f.scope, f.backends[1]); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("pre-provenance pool update on the guarded route returned %v", err)
		}
		f.settle(t, 1, edit)
		removedAt := f.fence.Revision
		withdrawn, err := f.owner.Withdraw(ctx, f.fence, removedAt, version, "withdraw")
		if err != nil || withdrawn != version+1 {
			t.Fatalf("withdraw of the guarded route returned %d, %v", withdrawn, err)
		}
		f.fence.Revision++
		f.assignment.current = f.fence
		activateRouteLedgerForTest(t, f.traffic, f.scope, f.fence)
		if got, err := f.traffic.Restore(ctx, f.scope, f.fence, removedAt, withdrawn, "legacy-restore", []Backend{f.backends[1]}); got != 0 || !errors.Is(err, ErrConflict) {
			t.Fatalf("unverified restore on the guarded route returned %d, %v", got, err)
		}
		f.assertNoPublication(t, VerifiedPoolCommand{CommandID: "legacy-restore", ExpectedEdgeVersion: withdrawn})
		f.apply(t, 0, "prepare-a-for-restore", 1)
		restore := f.poolCommand(t, "verified-restore", withdrawn, 0)
		restore.RemovedAtRevision = removedAt
		f.publish(t, restore)
		legacyScope := f.scope
		legacyScope.Address.EnvironmentID = "ien-00000000000000023"
		legacy := newRolloutSlotsFixture(t, admin, config, legacyScope)
		attempt := VerifiedPoolCommand{CommandID: "legacy-sibling-switch", ExpectedEdgeVersion: 1}
		if got, err := legacy.traffic.SwitchPool(ctx, legacy.scope, legacy.fence, attempt.ExpectedEdgeVersion,
			attempt.CommandID, []Backend{f.backends[0]}); got != 0 || !errors.Is(err, ErrConflict) {
			t.Fatalf("unverified switch on an unenrolled sibling returned %d, %v", got, err)
		}
		if err := legacyUpdate(legacy.scope, f.backends[1]); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("pre-provenance pool update on an unenrolled sibling returned %v", err)
		}
		legacy.assertNoPublication(t, attempt)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, legacy.traffic, legacy.scope))
	})

	t.Run("WAL loss leaves exact reservations, settlements and receipts recoverable", func(t *testing.T) {
		f := fixture(t, "wal-loss")
		version := f.seed(t)
		ctx := t.Context()
		change := f.change(1, "edit-b", 1)
		f.wal.denyConfirm.Store(true)
		edit, err := f.owner.ReserveSlotEdit(ctx, f.fence, change)
		f.wal.denyConfirm.Store(false)
		if !errors.Is(err, ErrUnavailable) || edit != (SlotEdit{}) {
			t.Fatalf("unconfirmed reservation exposed an edit: %+v, %v", edit, err)
		}
		f.rejectPublication(t, f.poolCommand(t, "blocked-by-unconfirmed-edit", version, 1), ErrConflict)
		edit, err = f.replica.ReserveSlotEdit(ctx, f.fence, change)
		if err != nil || edit.Change != change || edit.Epoch != 2 {
			t.Fatalf("reservation replay returned %+v, %v", edit, err)
		}
		f.settlement = func(context.Context, Scope, SlotEdit) (SlotEditResult, error) {
			f.wal.denyConfirm.Store(true)
			return SlotApplied, nil
		}
		err = f.owner.SettleSlotEdit(ctx, f.fence, edit)
		f.wal.denyConfirm.Store(false)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("settlement with lost WAL confirmation returned %v", err)
		}
		f.settlement = func(context.Context, Scope, SlotEdit) (SlotEditResult, error) {
			t.Error("an exact settlement replay requested the terminal outcome again")
			return "", ErrUnavailable
		}
		f.settle(t, 1, edit)
		command := f.poolCommand(t, "publication-with-lost-confirmation", version, 1)
		f.declare = func(context.Context, DeclarationIntent) error {
			f.wal.denyConfirm.Store(true)
			return nil
		}
		got, err := f.owner.ChangeVerifiedPool(ctx, f.fence, command)
		f.wal.denyConfirm.Store(false)
		f.declare = nil
		if !errors.Is(err, ErrUnavailable) || got != 0 {
			t.Fatalf("unconfirmed publication exposed a receipt: %d, %v", got, err)
		}
		f.observe = func(context.Context, *PoolEvidence) error {
			t.Error("an exact publication replay requested another workload observation")
			return ErrUnavailable
		}
		if got, err := f.replica.ChangeVerifiedPool(ctx, f.fence, command); err != nil || got != version+1 {
			t.Fatalf("publication replay returned %d, %v", got, err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[1], Accepting: true})
	})
}

func TestRouteRolloutProgressFlushesWALPrefixPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("rollout-wal-prefix"))
	f.enable(t)
	version := f.seed(t)
	routeLedgerAdmitForTest(t, f.traffic, f.scope, f.fence, "before-rollback", f.backends[0])

	f.fence.Revision++
	f.assignment.current = f.fence
	activateRouteLedgerForTest(t, f.traffic, f.scope, f.fence)
	f.apply(t, 1, "restore-b", f.epochs[1])

	probe := &routeWALPrefixProbe{admin: admin}
	config.ConnConfig.Tracer = probe
	f.replica.ledger = openRouteLedgerForTest(t, config, probe)
	upstream := f.replica.config.Authority
	authorizations := 0
	denyController := false
	f.replica.config.Authority = testRolloutFenceAuthority(func(ctx context.Context, scope Scope, fence Fence, preparing bool) ([]store.FenceTarget, error) {
		authorizations++
		if probe.confirmed == "" {
			t.Error("rollout authorized before confirming the snapshot boundary")
		}
		if denyController {
			return nil, ErrStale
		}
		return upstream.AuthorizeRouteFence(ctx, scope, fence, preparing)
	})

	probe.arm()
	progress, err := f.replica.ReadRolloutProgress(t.Context(), f.fence)
	if errors.Is(err, ErrUnavailable) && progress.Slots == nil && authorizations == 0 {
		t.Log("unconfirmed rollout progress was withheld before controller authorization")
	}
	probe.check(t, "read rollout", err)
	if err != nil || authorizations != 1 || progress.Fence != f.fence || !progress.Open ||
		progress.EdgeVersion != version || progress.PoolCommandID != "initial-a" || len(progress.Slots) != 2 ||
		!progress.Slots[0].Accepting || progress.Slots[0].InFlight != 1 ||
		progress.Slots[1].Accepting || progress.Slots[1].InFlight != 0 || progress.Slots[1].Result != SlotApplied ||
		progress.Slots[1].Edit == nil || progress.Slots[1].Edit.Fence != f.fence {
		t.Fatalf("rollout read lost the exact retained pool or confirmed standby edit: %+v, %v", progress, err)
	}

	probe.arm()
	probe.denyConfirm.Store(true)
	progress, err = f.replica.ReadRolloutProgress(t.Context(), f.fence)
	probe.check(t, "rollout confirmation denied", err)
	if !errors.Is(err, ErrUnavailable) || progress.Slots != nil || authorizations != 1 {
		t.Fatalf("local flush exposed rollout progress without independent WAL confirmation: %+v, %v", progress, err)
	}

	probe.arm()
	probe.denyConfirm.Store(false)
	denyController = true
	progress, err = f.replica.ReadRolloutProgress(t.Context(), f.fence)
	probe.check(t, "rollout controller denied", err)
	if !errors.Is(err, ErrStale) || progress.Slots != nil || authorizations != 2 {
		t.Fatalf("confirmed WAL exposed rollout progress without current controller authorization: %+v, %v", progress, err)
	}
}

func TestRouteRolloutSlotAdoptionPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("rollout-adoption"))
	ctx := t.Context()
	legacy := routeLedgerTestScope("legacy-before-adoption")
	legacy.Address.EnvironmentID = "ien-00000000000000022"
	activateRouteLedgerForTest(t, f.traffic, legacy, f.fence)
	backend := f.backends[0]
	version := routeLedgerSwitchForTest(t, f.traffic, legacy, f.fence, "legacy-pool", []Backend{backend})
	rejectEnrollment := func(phase string) {
		t.Helper()
		if err := f.owner.EnableRolloutSlots(ctx, f.fence); !errors.Is(err, ErrConflict) {
			t.Fatalf("enrollment with %s legacy traffic returned %v", phase, err)
		}
		var registered bool
		if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY iori_route.rollout_slots WHERE scope_key = $1)`, f.scopeKey).Scan(&registered); err != nil || registered {
			t.Fatalf("enrollment with %s legacy traffic left registered slots: %t, %v", phase, registered, err)
		}
	}
	rejectEnrollment("accepting")
	claim := routeLedgerAdmitForTest(t, f.traffic, legacy, f.fence, "legacy-request", backend)
	if got, err := f.traffic.Withdraw(ctx, legacy, f.fence, f.fence.Revision, version, "legacy-withdraw"); got != version+1 || err != nil {
		t.Fatalf("legacy withdrawal returned %d, %v", got, err)
	}
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, legacy), Destination{Backend: backend, InFlight: 1})
	rejectEnrollment("draining")
	if err := f.traffic.Finish(ctx, legacy, claim); err != nil {
		t.Fatal(err)
	}
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, legacy))
	f.enable(t)
	f.apply(t, 0, "install-a", 0)
	f.publish(t, f.poolCommand(t, "initial-a", 1, 0))
}

func lockRolloutTable(t *testing.T, ctx context.Context, admin *pgxpool.Pool, table string) (pgx.Tx, int32) {
	t.Helper()
	lock, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = lock.Rollback(cleanup)
	})
	if _, err := lock.Exec(ctx, `LOCK TABLE `+pgx.Identifier{"iori_route", table}.Sanitize()+` IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	var pid int32
	if err := lock.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return lock, pid
}

type rolloutPublicationResult struct {
	version int64
	err     error
}

func startRolloutPublication(ctx context.Context, owner *FenceOwner, fence Fence, command VerifiedPoolCommand) <-chan rolloutPublicationResult {
	results := make(chan rolloutPublicationResult, 1)
	go func() {
		version, err := owner.ChangeVerifiedPool(ctx, fence, command)
		results <- rolloutPublicationResult{version: version, err: err}
	}()
	return results
}

type rolloutReservationResult struct {
	edit SlotEdit
	err  error
}

func TestRouteRolloutPoolReadyMaintenancePostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("rollout-ready-maintenance"))
	f.enable(t)
	f.apply(t, 0, "install-a", 0)
	f.apply(t, 1, "install-b", 0)
	ctx := t.Context()
	fullA, fullB := []string{"pod-a1", "pod-a2", "pod-a3"}, []string{"pod-b1", "pod-b2", "pod-b3"}
	slotsByPod := map[string]int{"pod-a1": 0, "pod-a2": 0, "pod-a3": 0, "replacement-a": 0, "pod-b1": 1, "pod-b2": 1, "pod-b3": 1}
	backendFor := func(pod string) Backend {
		slot := f.slots[slotsByPod[pod]]
		return Backend{ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, PodUID: pod}
	}
	var observations int
	f.owner.config.PoolAuthority = testRoutePoolAuthority(func(ctx context.Context, query PoolQuery) (*PoolEvidence, error) {
		observations++
		ids, observed := query.Selection.InstanceIDs, query.Selection.ObservedAt
		if len(ids) < 3 && !query.AllowPartial {
			return nil, ErrInvalid
		}
		slot := f.slots[slotsByPod[ids[0]]]
		evidence := &PoolEvidence{TargetID: f.slots[0].TargetID, ComponentID: "web", SnapshotID: "ready-" + ids[0],
			ObservedAt: observed, ValidFrom: observed, WorkloadUID: slot.DeploymentUID, SlotEpoch: f.sampled[observed], DeclaredReplicas: 3}
		for _, id := range ids {
			evidence.Instances = append(evidence.Instances, RouteInstance{Backend: backendFor(id), Generation: query.Fence.Generation,
				Revision: query.Fence.Revision, ImageDigest: routeLedgerTestDigest("c"), RuntimeImageDigest: routeLedgerTestDigest("d"),
				AppliedFingerprint: routeLedgerTestDigest("e")})
		}
		if f.observe != nil {
			return evidence, f.observe(ctx, evidence)
		}
		return evidence, nil
	})
	command := func(id string, version int64, slot int, ids ...string) VerifiedPoolCommand {
		cmd := f.poolCommand(t, id, version, slot)
		cmd.Selection.InstanceIDs = ids
		return cmd
	}
	f.rejectPublication(t, command("empty", 1, 0), ErrInvalid)
	f.rejectPublication(t, command("first-partial", 1, 0, fullA[0]), ErrInvalid)
	version := f.publish(t, command("initial-full", 1, 0, fullA...))
	oldClaim, err := f.traffic.Admit(ctx, f.scope, "pending-before-prune")
	if err != nil {
		t.Fatal(err)
	}
	keeper := backendFor(fullA[0])
	if keeper == oldClaim.Backend {
		keeper = backendFor(fullA[1])
	}
	f.rejectPublication(t, command("partial-other-slot", version, 1, fullB[0]), ErrConflict)
	f.rejectPublication(t, command("partial-new-pod", version, 0, "replacement-a"), ErrConflict)
	f.observe = func(_ context.Context, evidence *PoolEvidence) error {
		evidence.ComponentID = "other-web"
		return nil
	}
	f.rejectPublication(t, command("partial-other-component", version, 0, keeper.PodUID), ErrConflict)
	f.observe = nil
	oldFull := command("delayed-full-recovery", version, 0, fullA...)
	prune := command("prune-to-ready", version, 0, keeper.PodUID)
	prunedVersion := f.publish(t, prune)
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope),
		Destination{Backend: keeper, Accepting: true}, Destination{Backend: oldClaim.Backend, InFlight: 1})
	newClaim := routeLedgerAdmitForTest(t, f.traffic, f.scope, f.fence, "new-after-prune", keeper)
	if err := f.traffic.Finish(ctx, f.scope, newClaim); err != nil {
		t.Fatal(err)
	}
	f.rejectPublication(t, command("partial-same-pool", prunedVersion, 0, keeper.PodUID), ErrConflict)
	oldFull.ExpectedEdgeVersion = prunedVersion
	f.rejectPublication(t, oldFull, ErrStale)

	// Draining the last excluded destination advances only the edge version.
	if err := f.traffic.Finish(ctx, f.scope, oldClaim); err != nil {
		t.Fatal(err)
	}
	version = prunedVersion + 1
	snapshot := routeLedgerSnapshotForTest(t, f.traffic, f.scope)
	if snapshot.EdgeVersion != version {
		t.Fatalf("drain edge version = %d, want %d", snapshot.EdgeVersion, version)
	}
	checkRouteLedgerDestinations(t, snapshot, Destination{Backend: keeper, Accepting: true})
	f.observe = func(_ context.Context, evidence *PoolEvidence) error {
		evidence.ValidFrom = oldFull.Selection.ObservedAt
		return nil
	}
	f.rejectPublication(t, command("older-evidence-interval", version, 0, fullA...), ErrStale)
	f.observe = nil
	version = f.publish(t, command("fresh-full-recovery", version, 0, fullA...))
	oldFull.CommandID, oldFull.ExpectedEdgeVersion = "delayed-full-after-recovery", version
	oldPrune := prune
	oldPrune.CommandID, oldPrune.ExpectedEdgeVersion = "delayed-prune-after-recovery", version
	before := observations
	f.rejectPublication(t, oldFull, ErrStale)
	f.rejectPublication(t, oldPrune, ErrStale)
	if observations != before+2 {
		t.Fatalf("delayed observations did not reach the final pool check: %d reads, want %d", observations-before, 2)
	}
	if replay, err := f.owner.ChangeVerifiedPool(ctx, f.fence, prune); err != nil || replay != prunedVersion {
		t.Fatalf("prune receipt = %d, %v, want %d", replay, err, prunedVersion)
	}
	version = f.publish(t, command("select-full-b", version, 1, fullB...))
	oldFull.CommandID, oldFull.ExpectedEdgeVersion = "delayed-full-back-switch", version
	before = observations
	f.rejectPublication(t, oldFull, ErrStale)
	if observations != before+1 {
		t.Fatalf("delayed back-switch did not reach the final pool check: %d reads", observations-before)
	}
	f.rejectPublication(t, command("partial-back-switch", version, 0, keeper.PodUID), ErrConflict)
	version = f.publish(t, command("fresh-full-back-switch", version, 0, fullA...))

	// A new controller can inherit traffic for the same desired revision,
	// but cannot count the previous generation's applied slot as a new one.
	f.fence.Generation++
	f.fence.ControllerID = "controller-b"
	f.assignment.current = f.fence
	activateRouteLedgerForTest(t, f.traffic, f.scope, f.fence)
	f.owner.config.ControllerID = f.fence.ControllerID
	f.replica.config.ControllerID = f.fence.ControllerID
	f.rejectPublication(t, command("partial-old-generation", version, 0, keeper.PodUID), ErrStale)
	f.apply(t, 1, "install-b-next-generation", 1)
	f.rejectPublication(t, command("partial-new-generation-other-slot", version, 1, fullB[0]), ErrConflict)
	version = f.publish(t, command("full-new-generation", version, 1, fullB...))

	removedAt := f.fence.Revision
	withdrawn, err := f.owner.Withdraw(ctx, f.fence, removedAt, version, "withdraw-b")
	if err != nil || withdrawn != version+1 {
		t.Fatalf("withdraw = %d, %v", withdrawn, err)
	}
	f.fence.Revision++
	f.assignment.current = f.fence
	activateRouteLedgerForTest(t, f.traffic, f.scope, f.fence)
	f.apply(t, 1, "prepare-b-restore", 2)
	partialRestore := command("partial-restore", withdrawn, 1, fullB[0])
	partialRestore.RemovedAtRevision = removedAt
	f.rejectPublication(t, partialRestore, ErrInvalid)
	fullRestore := command("full-restore", withdrawn, 1, fullB...)
	fullRestore.RemovedAtRevision = removedAt
	f.publish(t, fullRestore)
}

func startRolloutReservation(ctx context.Context, owner *FenceOwner, fence Fence, change SlotChange) <-chan rolloutReservationResult {
	results := make(chan rolloutReservationResult, 1)
	go func() {
		edit, err := owner.ReserveSlotEdit(ctx, fence, change)
		results <- rolloutReservationResult{edit: edit, err: err}
	}()
	return results
}

type rolloutSlotsFixture struct {
	admin          *pgxpool.Pool
	traffic        *Store
	wal            *routeLedgerTestWAL
	scope          Scope
	scopeKey       string
	fence          Fence
	slots          [2]DeploymentSlot
	backends       [2]Backend
	epochs         [2]int64
	sampled        map[time.Time]int64
	assignment     *routeFenceAssignment
	owner, replica *FenceOwner
	observe        func(context.Context, *PoolEvidence) error
	settlement     testSlotSettlement
	declare        testRouteDeclarationAuthority
}

func newRolloutSlotsFixture(t *testing.T, admin *pgxpool.Pool, config *pgxpool.Config, scope Scope) *rolloutSlotsFixture {
	t.Helper()
	ctx := t.Context()
	scopeKey, _, err := hashedJSON("iori/route-scope/v1", scope)
	if err != nil {
		t.Fatal(err)
	}
	f := &rolloutSlotsFixture{admin: admin, scope: scope, scopeKey: scopeKey, wal: new(routeLedgerTestWAL), sampled: make(map[time.Time]int64)}
	route := store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}
	targets := []store.FenceTarget{route}
	for i, suffix := range []string{"a", "b"} {
		physical := scope.Address.EnvironmentID + "-" + scope.RouteID + "-" + suffix
		f.slots[i] = DeploymentSlot{TargetID: "workload-" + scope.RouteID + "-" + suffix, ClusterID: "cluster-a",
			NamespaceUID: "namespace-a", DeploymentUID: "deployment-" + physical}
		f.backends[i] = Backend{ClusterID: f.slots[i].ClusterID, NamespaceUID: f.slots[i].NamespaceUID, PodUID: "pod-" + physical}
		targets = append(targets, store.FenceTarget{Kind: "workloads", TargetID: f.slots[i].TargetID})
	}
	targets, digest, ok := store.CanonicalFenceTargets(targets)
	if !ok {
		t.Fatal("invalid fixture targets")
	}
	f.fence = Fence{Generation: 1, Revision: 2, ControllerID: "controller-a", TargetsDigest: digest}
	f.assignment = &routeFenceAssignment{current: f.fence, active: true, targets: targets}
	proofScopes := []fenceproof.Scope{{Kind: route.Kind, TargetID: route.TargetID, Mechanism: FenceMechanism}}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := fenceproof.NewSigner("fixture", "fixture", "key", private, proofScopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier("fixture", []fenceproof.TrustedKey{{Issuer: "fixture", KeyID: "key", PublicKey: public, Scopes: proofScopes}})
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := OpenWithDeclarations(ctx, config.Copy(), f.wal, testRouteDeclarationAuthority(func(ctx context.Context, intent DeclarationIntent) error {
		if f.declare != nil {
			return f.declare(ctx, intent)
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	f.traffic = openRouteLedgerForTest(t, config, f.wal)
	ownerConfig := FenceOwnerConfig{Scope: scope, ControllerID: f.fence.ControllerID, Authority: f.assignment,
		Signer: signer, Verifier: verifier, PoolAuthority: testRoutePoolAuthority(f.readback), RolloutSlots: f.slots[:],
		SlotSettlement: testSlotSettlement(func(ctx context.Context, scope Scope, edit SlotEdit) (SlotEditResult, error) {
			if f.settlement != nil {
				return f.settlement(ctx, scope, edit)
			}
			return SlotApplied, nil
		})}
	f.owner, err = NewFenceOwner(ledger, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	f.replica, err = NewFenceOwner(f.traffic, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	activateRouteLedgerForTest(t, f.traffic, scope, f.fence)
	return f
}

func (f *rolloutSlotsFixture) enable(t *testing.T) {
	t.Helper()
	if err := f.owner.EnableRolloutSlots(t.Context(), f.fence); err != nil {
		t.Fatal(err)
	}
}

type testSlotSettlement func(context.Context, Scope, SlotEdit) (SlotEditResult, error)

type testRolloutFenceAuthority func(context.Context, Scope, Fence, bool) ([]store.FenceTarget, error)

func (f testRolloutFenceAuthority) AuthorizeRouteFence(ctx context.Context, scope Scope, fence Fence, preparing bool) ([]store.FenceTarget, error) {
	return f(ctx, scope, fence, preparing)
}

func (f testSlotSettlement) ConfirmSlotSettlement(ctx context.Context, scope Scope, edit SlotEdit) (SlotEditResult, error) {
	return f(ctx, scope, edit)
}

func (f *rolloutSlotsFixture) readback(ctx context.Context, query PoolQuery) (*PoolEvidence, error) {
	if query.Scope != f.scope || len(query.Selection.InstanceIDs) != 1 {
		return nil, ErrUnavailable
	}
	for i, backend := range f.backends {
		if backend.PodUID != query.Selection.InstanceIDs[0] {
			continue
		}
		observed := query.Selection.ObservedAt
		epoch, exists := f.sampled[observed]
		if !exists {
			return nil, ErrUnavailable
		}
		evidence := &PoolEvidence{TargetID: f.slots[i].TargetID, WorkloadUID: f.slots[i].DeploymentUID,
			ComponentID: "web", SnapshotID: "observed-" + backend.PodUID, ObservedAt: observed, ValidFrom: observed, SlotEpoch: epoch,
			DeclaredReplicas: 1,
			Instances: []RouteInstance{{Backend: backend, Generation: query.Fence.Generation, Revision: query.Fence.Revision,
				ImageDigest: routeLedgerTestDigest("c"), RuntimeImageDigest: routeLedgerTestDigest("d"), AppliedFingerprint: routeLedgerTestDigest("e")}}}
		if f.observe != nil {
			if err := f.observe(ctx, evidence); err != nil {
				return nil, err
			}
		}
		return evidence, nil
	}
	return nil, ErrUnavailable
}

func (f *rolloutSlotsFixture) poolCommand(t *testing.T, id string, version int64, slot int) VerifiedPoolCommand {
	t.Helper()
	// ObservedAt is millisecond-aligned and must be strictly after the settlement seal.
	var now time.Time
	if err := f.admin.QueryRow(t.Context(), `SELECT pg_catalog.clock_timestamp() FROM pg_catalog.pg_sleep(0.002)`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	observed := now.UTC().Truncate(time.Millisecond)
	f.sampled[observed] = f.epochs[slot]
	return VerifiedPoolCommand{CommandID: id, ExpectedEdgeVersion: version,
		Selection: PoolSelection{InstanceIDs: []string{f.backends[slot].PodUID}, ObservedAt: observed}}
}

func (f *rolloutSlotsFixture) change(slot int, id string, epoch int64) SlotChange {
	return SlotChange{TargetID: f.slots[slot].TargetID, CommandID: id, ChangeDigest: routeLedgerTestDigest("a"), PreviousEpoch: epoch}
}

func (f *rolloutSlotsFixture) seed(t *testing.T) int64 {
	t.Helper()
	f.apply(t, 0, "install-a", 0)
	f.apply(t, 1, "install-b", 0)
	return f.publish(t, f.poolCommand(t, "initial-a", 1, 0))
}

func (f *rolloutSlotsFixture) reserve(t *testing.T, change SlotChange) SlotEdit {
	t.Helper()
	edit, err := f.owner.ReserveSlotEdit(t.Context(), f.fence, change)
	if err != nil || edit.Fence != f.fence || edit.Change != change || edit.Epoch != change.PreviousEpoch+1 {
		t.Fatalf("reserve %q returned %+v, %v", change.CommandID, edit, err)
	}
	return edit
}

func (f *rolloutSlotsFixture) apply(t *testing.T, slot int, id string, epoch int64) {
	t.Helper()
	f.settle(t, slot, f.reserve(t, f.change(slot, id, epoch)))
}

func (f *rolloutSlotsFixture) settle(t *testing.T, slot int, edit SlotEdit) {
	t.Helper()
	if err := f.replica.SettleSlotEdit(t.Context(), f.fence, edit); err != nil {
		t.Fatalf("settle %q: %v", edit.Change.CommandID, err)
	}
	observed, err := f.replica.ReadAppliedSlot(t.Context(), f.fence, f.slots[slot].TargetID)
	if err != nil || observed != edit {
		t.Fatalf("read applied edit returned %+v, %v", observed, err)
	}
	f.epochs[slot] = observed.Epoch
}

func (f *rolloutSlotsFixture) publish(t *testing.T, command VerifiedPoolCommand) int64 {
	t.Helper()
	version, err := f.owner.ChangeVerifiedPool(t.Context(), f.fence, command)
	if err != nil || version != command.ExpectedEdgeVersion+1 {
		t.Fatalf("publish %q returned %d, %v", command.CommandID, version, err)
	}
	return version
}

func (f *rolloutSlotsFixture) rejectReservation(t *testing.T, change SlotChange, want error) {
	t.Helper()
	if got, err := f.replica.ReserveSlotEdit(t.Context(), f.fence, change); got != (SlotEdit{}) || !errors.Is(err, want) {
		t.Fatalf("reserve %q returned %+v, %v, want %v", change.CommandID, got, err, want)
	}
}

func (f *rolloutSlotsFixture) rejectPublication(t *testing.T, command VerifiedPoolCommand, want error) {
	t.Helper()
	if got, err := f.owner.ChangeVerifiedPool(t.Context(), f.fence, command); got != 0 || !errors.Is(err, want) {
		t.Fatalf("publish %q returned %d, %v, want %v", command.CommandID, got, err, want)
	}
	f.assertNoPublication(t, command)
}

func (f *rolloutSlotsFixture) assertNoPublication(t *testing.T, command VerifiedPoolCommand) {
	t.Helper()
	if got := routeLedgerSnapshotForTest(t, f.traffic, f.scope).EdgeVersion; got != command.ExpectedEdgeVersion {
		t.Fatalf("rejected publication %q changed the route version to %d", command.CommandID, got)
	}
	var recorded bool
	if err := f.admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM ONLY iori_route.commands WHERE scope_key = $1 AND command_id = $2)`,
		f.scopeKey, command.CommandID).Scan(&recorded); err != nil || recorded {
		t.Fatalf("rejected publication %q left a receipt: %t, %v", command.CommandID, recorded, err)
	}
}

func (f testRolloutFenceAuthority) AuthorizeRouteOpening(ctx context.Context, scope Scope, checkpoint ClosedFence,
	measuredAt time.Time, submission BarrierSubmission, verifier *fenceproof.Verifier) (OpeningPermit, error) {
	targets, err := f(ctx, scope, checkpoint.Fence, false)
	if err != nil {
		return OpeningPermit{}, err
	}
	return VerifyRouteBarrier(measuredAt, scope, checkpoint, submission, targets, verifier)
}

func (f testRolloutFenceAuthority) AuthorizeOpenRouteFence(ctx context.Context, scope Scope, fence Fence, _ string) ([]store.FenceTarget, error) {
	return f(ctx, scope, fence, false)
}
