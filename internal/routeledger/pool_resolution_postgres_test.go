// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestInitialPoolResolutionPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	fixture := func(t *testing.T, name string) *rolloutSlotsFixture {
		t.Helper()
		f := newRolloutSlotsFixture(t, admin, config, routeLedgerTestScope("resolve-"+name))
		f.enable(t)
		f.apply(t, 0, "install-a", 0)
		return f
	}
	digest := func(t *testing.T, f *rolloutSlotsFixture, command VerifiedPoolCommand) string {
		t.Helper()
		intent, err := VerifiedPoolIntentDigest(f.scope, f.fence, command)
		if err != nil {
			t.Fatal(err)
		}
		return intent
	}
	t.Run("expiration seals the original immutable key only after confirmed WAL", func(t *testing.T) {
		f := fixture(t, "negative")
		ctx := t.Context()
		command := f.poolCommand(t, "lost-before-send", 1, 0)
		// A point in the future also falls outside the freshness interval.
		// It must remain unresolved until the upper bound has elapsed.
		command.Selection.ObservedAt = command.Selection.ObservedAt.Add(time.Minute)
		if result, err := f.owner.ResolvePoolPublication(ctx, f.fence, command, digest(t, f, command)); !errors.Is(err, ErrStale) || result != (PoolResolution{}) {
			t.Fatalf("future observation resolution: %+v, %v", result, err)
		}
		f.assertNoPublication(t, command)
		command.Selection.ObservedAt = command.Selection.ObservedAt.Add(-2 * time.Minute)
		intent := digest(t, f, command)
		wrongScope := f.scope
		wrongScope.RouteVersion = "v2"
		wrongIntent, err := VerifiedPoolIntentDigest(wrongScope, f.fence, command)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := f.owner.ResolvePoolPublication(ctx, f.fence, command, wrongIntent); !errors.Is(err, ErrConflict) || result != (PoolResolution{}) {
			t.Fatalf("foreign scope reached resolution: %+v, %v", result, err)
		}
		f.assertNoPublication(t, command)
		f.wal.denyConfirm.Store(true)
		if result, err := f.owner.ResolvePoolPublication(ctx, f.fence, command, intent); !errors.Is(err, ErrUnavailable) || result != (PoolResolution{}) {
			t.Fatalf("returned a negative before WAL confirmation: %+v, %v", result, err)
		}
		var sealedAt time.Time
		if err := admin.QueryRow(ctx, `SELECT expired_unapplied_at FROM ONLY iori_route.commands
			WHERE scope_key = $1 AND command_id = $2 AND intent_digest = $3 AND edge_version IS NULL AND workload_provenance IS NULL`,
			f.scopeKey, command.CommandID, intent).Scan(&sealedAt); err != nil || sealedAt.Before(command.Selection.ObservedAt.Add(PoolObservationLifetime)) {
			t.Fatalf("locally committed seal: %v, %v", sealedAt, err)
		}
		f.wal.denyConfirm.Store(false)
		result, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent)
		if err != nil || result.State != PoolExpiredUnapplied || result.CommandID != command.CommandID || result.IntentDigest != intent ||
			result.EdgeVersion != 0 || !result.ExpiredAt.Equal(sealedAt) {
			t.Fatalf("reopened exact negative: %+v, %v", result, err)
		}
		if snapshot := routeLedgerSnapshotForTest(t, f.traffic, f.scope); snapshot.EdgeVersion != 1 || len(snapshot.Destinations) != 0 {
			t.Fatalf("negative receipt modified the route: %+v", snapshot)
		}
		if _, err := f.owner.ReadAppliedSlot(ctx, f.fence, f.slots[0].TargetID); err != nil {
			t.Fatalf("negative receipt modified the applied Deployment slot: %v", err)
		}
		changed := command
		changed.Selection.ObservedAt = changed.Selection.ObservedAt.Add(-time.Second)
		if result, err := f.owner.ResolvePoolPublication(ctx, f.fence, changed, digest(t, f, changed)); !errors.Is(err, ErrConflict) || result != (PoolResolution{}) {
			t.Fatalf("reused the seal for a different payload: %+v, %v", result, err)
		}
		if got, err := f.owner.ChangeVerifiedPool(ctx, f.fence, command); !errors.Is(err, ErrConflict) || got != 0 {
			t.Fatalf("exact positive replay of a sealed key: %d, %v", got, err)
		}
		// Simulate an older process that has already passed its receipt check.
		// Even a direct INSERT is unable to create a later positive receipt.
		tx, err := f.traffic.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, `INSERT INTO iori_route.commands(scope_key, command_id, intent_digest, edge_version) VALUES ($1, $2, $3, 2)`,
			f.scopeKey, command.CommandID, intent)
		var duplicate *pgconn.PgError
		if !errors.As(err, &duplicate) || duplicate.Code != "23505" || duplicate.ConstraintName != "commands_pkey" {
			t.Fatalf("old positive writer bypassed immutable key: %v", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		f.publish(t, f.poolCommand(t, "fresh-distinct", 1, 0))
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[0], Accepting: true})
	})

	t.Run("a locally committed positive wins resolution and survives migration replay", func(t *testing.T) {
		f := fixture(t, "positive")
		ctx := t.Context()
		command := f.poolCommand(t, "lost-applied", 1, 0)
		f.observe = func(context.Context, *PoolEvidence) error {
			f.wal.denyConfirm.Store(true)
			return nil
		}
		if got, err := f.owner.ChangeVerifiedPool(ctx, f.fence, command); !errors.Is(err, ErrUnavailable) || got != 0 {
			t.Fatalf("published without remote WAL confirmation: %d, %v", got, err)
		}
		intent := digest(t, f, command)
		if result, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent); !errors.Is(err, ErrUnavailable) || result != (PoolResolution{}) {
			t.Fatalf("confirmed a locally committed positive before WAL: %+v, %v", result, err)
		}
		f.wal.denyConfirm.Store(false)
		// Damage the outcome constraint without changing its name. Startup
		// must refuse the schema before advertising the recovery action.
		routeLedgerTestExec(t, admin, `ALTER TABLE iori_route.commands DROP CONSTRAINT commands_outcome,
			ADD CONSTRAINT commands_outcome CHECK (TRUE)`)
		if store, err := Open(ctx, config.Copy(), f.wal); err == nil {
			store.Close()
			t.Fatal("opened a route ledger without its exact outcome constraint")
		}
		routeLedgerTestExec(t, admin, `ALTER TABLE iori_route.commands DROP CONSTRAINT commands_outcome`)
		migration, err := os.ReadFile("../../deploy/postgresql/20261205170000_route_ledger.sql")
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			routeLedgerTestExec(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
		}
		for range 2 {
			result, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent)
			if err != nil || result != (PoolResolution{State: PoolApplied, CommandID: command.CommandID, IntentDigest: intent, EdgeVersion: 2}) {
				t.Fatalf("resolved already committed publication: %+v, %v", result, err)
			}
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, f.traffic, f.scope), Destination{Backend: f.backends[0], Accepting: true})
	})
	t.Run("expired successor preserves the serving pool and seals its exact predecessor CAS", func(t *testing.T) {
		f := fixture(t, "successor-negative")
		ctx := t.Context()
		f.apply(t, 1, "install-b", 0)
		edge := f.publish(t, f.poolCommand(t, "initial-a", 1, 0))
		command := f.poolCommand(t, "lost-successor", edge, 1)
		intent := digest(t, f, command)
		if result, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent); !errors.Is(err, ErrStale) || result != (PoolResolution{}) {
			t.Fatalf("sealed a successor whose observation remains live: %+v, %v", result, err)
		}
		f.assertNoPublication(t, command)
		command.Selection.ObservedAt = command.Selection.ObservedAt.Add(-time.Minute)
		intent = digest(t, f, command)
		f.wal.denyConfirm.Store(true)
		if result, err := f.owner.ResolvePoolPublication(ctx, f.fence, command, intent); !errors.Is(err, ErrUnavailable) || result != (PoolResolution{}) {
			t.Fatalf("returned a successor seal before WAL confirmation: %+v, %v", result, err)
		}
		f.wal.denyConfirm.Store(false)
		resolved, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent)
		if err != nil || resolved.State != PoolExpiredUnapplied || resolved.CommandID != command.CommandID ||
			resolved.IntentDigest != intent || resolved.EdgeVersion != 0 ||
			resolved.ExpiredAt.Before(command.Selection.ObservedAt.Add(PoolObservationLifetime)) {
			t.Fatalf("resolve exact expired successor: %+v, %v", resolved, err)
		}
		if version, err := f.owner.ChangeVerifiedPool(ctx, f.fence, command); version != 0 || !errors.Is(err, ErrConflict) {
			t.Fatalf("delayed successor bypassed its seal: %d, %v", version, err)
		}
		snapshot := routeLedgerSnapshotForTest(t, f.traffic, f.scope)
		if snapshot.EdgeVersion != edge {
			t.Fatalf("resolution advanced the edge: %+v", snapshot)
		}
		checkRouteLedgerDestinations(t, snapshot, Destination{Backend: f.backends[0], Accepting: true})
		f.publish(t, f.poolCommand(t, "fresh-successor", edge, 1))
		replayed, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent)
		if err != nil || replayed != resolved {
			t.Fatalf("later publication changed the immutable seal: %+v, %v", replayed, err)
		}
	})

	t.Run("a drain-only advance preserves a successor receipt and prevents an older CAS", func(t *testing.T) {
		f := fixture(t, "successor-drain")
		ctx := t.Context()
		f.apply(t, 1, "install-b", 0)
		edge := f.publish(t, f.poolCommand(t, "initial-a", 1, 0))
		held := routeLedgerAdmitForTest(t, f.traffic, f.scope, f.fence, "held-a", f.backends[0])
		command := f.poolCommand(t, "switch-b", edge, 1)
		appliedAt := f.publish(t, command)
		if err := f.traffic.Finish(ctx, f.scope, held); err != nil {
			t.Fatal(err)
		}
		progress, err := f.replica.ReadRolloutProgress(ctx, f.fence)
		if err != nil || progress.EdgeVersion != appliedAt+1 || progress.PoolCommandID != command.CommandID {
			t.Fatalf("drain changed the serving command or failed to advance edge: %+v, %v", progress, err)
		}
		intent := digest(t, f, command)
		if result, err := f.replica.ResolvePoolPublication(ctx, f.fence, command, intent); err != nil ||
			result != (PoolResolution{State: PoolApplied, CommandID: command.CommandID, IntentDigest: intent, EdgeVersion: appliedAt}) {
			t.Fatalf("resolved the successor with the live edge instead of its receipt: %+v, %v", result, err)
		}
		stale := f.poolCommand(t, "lost-before-drain", appliedAt, 0)
		stale.Selection.ObservedAt = stale.Selection.ObservedAt.Add(-time.Minute)
		intent = digest(t, f, stale)
		if result, err := f.replica.ResolvePoolPublication(ctx, f.fence, stale, intent); err != nil ||
			result.State != PoolExpiredUnapplied || result.CommandID != stale.CommandID || result.IntentDigest != intent {
			t.Fatalf("the drained edge did not close the expired CAS: %+v, %v", result, err)
		}
		snapshot := routeLedgerSnapshotForTest(t, f.traffic, f.scope)
		if snapshot.EdgeVersion != progress.EdgeVersion {
			t.Fatalf("resolution advanced the drained edge: %+v", snapshot)
		}
		checkRouteLedgerDestinations(t, snapshot, Destination{Backend: f.backends[1], Accepting: true})
	})

}
