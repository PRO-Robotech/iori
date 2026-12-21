// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

const captureRetiredSQLForTest = `SELECT iori_route.capture_retired($1, $2::jsonb, $3::bigint, $4::bigint, $5::bigint, $6, $7, $8)`

func TestRetiredRoutePostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	wal := new(routeLedgerTestWAL)
	edge := openRouteLedgerForTest(t, config, wal)
	replica := openRouteLedgerForTest(t, config, wal)
	ctx := t.Context()
	scope := routeLedgerTestScope("retired")
	first := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	second := first
	second.Revision = 2
	backend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	query := RetiredQuery{Scope: scope, Generation: second.Generation, Revision: second.Revision,
		RemovedAtRevision: 2, TargetsDigest: second.TargetsDigest}
	reader := routeLedgerSnapshotLoginForTest(t, admin, config, "reader", scope, nil)
	collector := routeLedgerSnapshotLoginForTest(t, admin, config, "collector_a", scope, &first.ControllerID)
	checkReader := testpostgres.TraceAdmission(t, reader)
	checkCollector := testpostgres.TraceAdmission(t, collector)
	owner := openRetiredStoreForTest(t, reader, collector, wal, scope, first.ControllerID)
	checkReader()
	checkCollector()

	activateRouteLedgerForTest(t, edge, scope, first)
	routeLedgerSwitchForTest(t, edge, scope, first, "publish", []Backend{backend})
	held := routeLedgerAdmitForTest(t, edge, scope, first, "held", backend)
	activateRouteLedgerForTest(t, edge, scope, second)
	if _, err := owner.CaptureRetired(ctx, query, "pending", second.ControllerID); !errors.Is(err, ErrStale) {
		t.Fatalf("captured before withdrawal: %v", err)
	}
	version := routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.Withdraw(ctx, scope, second, 2, version+1, "withdraw-2"); !errors.Is(err, ErrStale) {
		t.Fatalf("withdrawal with stale version: %v", err)
	}
	withdrawn, err := edge.Withdraw(ctx, scope, second, 2, version, "withdraw-2")
	if err != nil || withdrawn != version+1 {
		t.Fatalf("withdrawal version = %d, previous = %d: %v", withdrawn, version, err)
	}
	if replayed, err := replica.Withdraw(ctx, scope, second, 2, version, "withdraw-2"); err != nil || replayed != withdrawn {
		t.Fatalf("withdrawal replay = %d, want %d: %v", replayed, withdrawn, err)
	}
	if _, err := replica.SwitchPool(ctx, scope, second, withdrawn, "withdraw-2", []Backend{backend}); !errors.Is(err, ErrConflict) {
		t.Fatalf("command ID reset for switch: %v", err)
	}
	if _, err := edge.Admit(ctx, scope, "new"); !errors.Is(err, ErrNoBackend) {
		t.Fatalf("new admission after withdrawal: %v", err)
	}
	if _, err := edge.SwitchPool(ctx, scope, second, withdrawn, "publish-again", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("switch bypassed withdrawal: %v", err)
	}
	if _, err := edge.Restore(ctx, scope, second, 2, withdrawn, "restore-too-early", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("withdrawal reversed under the same revision: %v", err)
	}
	if _, err := owner.CaptureRetired(ctx, query, "pending", "controller-b"); !errors.Is(err, ErrStale) {
		t.Fatalf("different controller collected a snapshot: %v", err)
	}

	wantPending := RetiredLookup{Query: query, SnapshotID: "pending"}
	wal.denyConfirm.Store(true)
	if unknown, err := owner.CaptureRetired(ctx, query, wantPending.SnapshotID, second.ControllerID); !errors.Is(err, ErrUnavailable) || unknown.SnapshotID != "" {
		t.Fatalf("capture published a fact without WAL confirmation: %+v, %v", unknown, err)
	}
	if unknown, err := owner.ReadRetired(ctx, []RetiredLookup{wantPending}); !errors.Is(err, ErrUnavailable) || unknown != nil {
		t.Fatalf("read published a fact without WAL confirmation: %+v, %v", unknown, err)
	}
	wal.denyConfirm.Store(false)
	if err := edge.Finish(ctx, scope, held); err != nil {
		t.Fatalf("complete old admission: %v", err)
	}
	pending, err := owner.CaptureRetired(ctx, query, wantPending.SnapshotID, second.ControllerID)
	wantDestination := Destination{Backend: backend, InFlight: 1}
	if err != nil || pending.EdgeVersion != withdrawn || len(pending.Destinations) != 1 || pending.Destinations[0] != wantDestination {
		t.Fatalf("retry lost the original measurement: %+v, %v", pending, err)
	}
	zero, err := owner.CaptureRetired(ctx, query, "zero", second.ControllerID)
	if err != nil || zero.Destinations == nil || len(zero.Destinations) != 0 || zero.EdgeVersion <= pending.EdgeVersion || zero.MeasuredAt.Before(pending.MeasuredAt) {
		t.Fatalf("drained snapshot = %+v, pending = %+v: %v", zero, pending, err)
	}

	third := Fence{Generation: 2, Revision: 3, ControllerID: "controller-b", TargetsDigest: routeLedgerTestDigest("b")}
	activateRouteLedgerForTest(t, edge, scope, third)
	for _, snapshotID := range []string{"old-controller", wantPending.SnapshotID} {
		if _, err := owner.CaptureRetired(ctx, query, snapshotID, second.ControllerID); !errors.Is(err, ErrStale) {
			t.Fatalf("previous controller captured %q after handoff: %v", snapshotID, err)
		}
	}
	newCollector := routeLedgerSnapshotLoginForTest(t, admin, config, "collector_b", scope, &third.ControllerID)
	newOwner := openRetiredStoreForTest(t, reader, newCollector, wal, scope, third.ControllerID)
	advanced := RetiredQuery{Scope: scope, Generation: third.Generation, Revision: third.Revision,
		RemovedAtRevision: 2, TargetsDigest: third.TargetsDigest}
	if _, err := owner.CaptureRetired(ctx, advanced, "old-controller-current-fence", second.ControllerID); !errors.Is(err, ErrStale) {
		t.Fatalf("previous controller captured the current fence: %v", err)
	}
	version = routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.SwitchPool(ctx, scope, third, version, "new-controller", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("new controller bypassed withdrawal: %v", err)
	}
	if _, err := edge.Restore(ctx, scope, third, 3, version, "wrong-episode", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("restored another episode: %v", err)
	}
	if restored, err := edge.Restore(ctx, scope, third, 2, version, "restore-3", []Backend{backend}); err != nil || restored != version+1 {
		t.Fatalf("restore = %d, previous = %d: %v", restored, version, err)
	}
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, edge, scope), Destination{Backend: backend, Accepting: true})

	fourth := third
	fourth.Revision = 4
	activateRouteLedgerForTest(t, edge, scope, fourth)
	version = routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.Withdraw(ctx, scope, fourth, 4, version, "withdraw-4"); err != nil {
		t.Fatal(err)
	}
	next := RetiredQuery{Scope: scope, Generation: fourth.Generation, Revision: fourth.Revision,
		RemovedAtRevision: 4, TargetsDigest: fourth.TargetsDigest}
	if _, err := newOwner.CaptureRetired(ctx, next, wantPending.SnapshotID, fourth.ControllerID); !errors.Is(err, ErrConflict) {
		t.Fatalf("new episode replaced old snapshot ID: %v", err)
	}
	key, body := retiredScopeKeyForTest(t, scope)
	collectorSQL := openSnapshotSQLForTest(t, newCollector)
	_, err = collectorSQL.Exec(ctx, captureRetiredSQLForTest, key, body, next.Generation, next.Revision, next.RemovedAtRevision,
		next.TargetsDigest, wantPending.SnapshotID, fourth.ControllerID)
	requireSnapshotSQLState(t, "collector requesting previous episode by snapshot ID", "23505", err)
	latest, err := newOwner.CaptureRetired(ctx, next, "zero-four", fourth.ControllerID)
	if err != nil || latest.Destinations == nil || len(latest.Destinations) != 0 {
		t.Fatalf("new episode could not be captured: %+v, %v", latest, err)
	}
	lookups := []RetiredLookup{wantPending, {Query: next, SnapshotID: "zero"}, {Query: query, SnapshotID: "zero"},
		{Query: next, SnapshotID: latest.SnapshotID}}
	results, err := owner.ReadRetired(ctx, lookups)
	if want := []*RetiredSnapshot{&pending, nil, &zero, &latest}; err != nil || !reflect.DeepEqual(results, want) {
		t.Fatalf("historical exact batch = %+v, want %+v: %v", results, want, err)
	}
	t.Run("database privileges and exact scope", func(t *testing.T) {
		testRetiredSnapshotPrivileges(t, admin, config, edge, wal)
	})
	t.Run("capture waits for request completion and sees remaining traffic", func(t *testing.T) {
		testRetiredSnapshotCompletionLock(t, admin, config, edge, wal)
	})
}

func testRetiredSnapshotPrivileges(t *testing.T, admin *pgxpool.Pool, config *pgxpool.Config, edge *Store, wal *routeLedgerTestWAL) {
	t.Helper()
	ctx := t.Context()
	scope := routeLedgerTestScope("snapshot-acl")
	foreign := routeLedgerTestScope("snapshot-acl-foreign")
	fence := Fence{Generation: 1, Revision: 2, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	query := withdrawRouteForSnapshotTest(t, edge, scope, fence)
	foreignQuery := withdrawRouteForSnapshotTest(t, edge, foreign, fence)
	readerConfig := routeLedgerSnapshotLoginForTest(t, admin, config, "acl_reader", scope, nil)
	collectorConfig := routeLedgerSnapshotLoginForTest(t, admin, config, "acl_collector", scope, &fence.ControllerID)
	foreignReader := routeLedgerSnapshotLoginForTest(t, admin, config, "acl_foreign_reader", foreign, nil)
	foreignCollector := routeLedgerSnapshotLoginForTest(t, admin, config, "acl_foreign_collector", foreign, &fence.ControllerID)
	owner := openRetiredStoreForTest(t, readerConfig, collectorConfig, wal, scope, fence.ControllerID)
	foreignOwner := openRetiredStoreForTest(t, foreignReader, foreignCollector, wal, foreign, fence.ControllerID)
	if _, err := foreignOwner.CaptureRetired(ctx, foreignQuery, "foreign-proof", fence.ControllerID); err != nil {
		t.Fatalf("capture legitimate foreign evidence: %v", err)
	}
	foreignLookup := RetiredLookup{Query: foreignQuery, SnapshotID: "foreign-proof"}
	if got, err := foreignOwner.ReadRetired(ctx, []RetiredLookup{foreignLookup}); err != nil || len(got) != 1 || got[0] == nil {
		t.Fatalf("exact foreign identity could not read its own evidence: %+v, %v", got, err)
	}
	if _, err := owner.CaptureRetired(ctx, foreignQuery, "foreign-proof", fence.ControllerID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Go collector accepted a foreign scope: %v", err)
	}
	if _, err := owner.ReadRetired(ctx, []RetiredLookup{foreignLookup}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Go reader accepted a foreign scope: %v", err)
	}
	for _, profile := range []struct {
		name              string
		reader, collector *pgxpool.Config
		boundScope        Scope
		boundController   string
	}{
		{"foreign scope", readerConfig, collectorConfig, foreign, fence.ControllerID},
		{"foreign collector login", readerConfig, foreignCollector, scope, fence.ControllerID},
		{"different controller", readerConfig, collectorConfig, scope, "controller-b"},
		{"edge reader", config, collectorConfig, scope, fence.ControllerID},
		{"edge collector", readerConfig, config, scope, fence.ControllerID},
		{"reader in collector pool", readerConfig, foreignReader, scope, fence.ControllerID},
		{"collector in reader pool", foreignCollector, collectorConfig, scope, fence.ControllerID},
		{"same login for both pools", readerConfig, readerConfig, scope, fence.ControllerID},
	} {
		t.Run(profile.name, func(t *testing.T) {
			requireRetiredStartupRejected(t, profile.reader, profile.collector, wal, profile.boundScope, profile.boundController)
		})
	}
	collectorUser := pgx.Identifier{collectorConfig.ConnConfig.User}.Sanitize()
	for _, change := range []struct{ name, enable, restore string }{
		{"collector gains a raw table grant", `GRANT SELECT (snapshot) ON iori_route.retired_snapshots TO ` + collectorUser,
			`REVOKE SELECT (snapshot) ON iori_route.retired_snapshots FROM ` + collectorUser},
		{"collector gains reader membership", `GRANT iori_route_snapshot_reader TO ` + collectorUser,
			`REVOKE iori_route_snapshot_reader FROM ` + collectorUser},
		{"reader function loses definer", `ALTER FUNCTION iori_route.read_retired(text,jsonb,text[]) SECURITY INVOKER`,
			`ALTER FUNCTION iori_route.read_retired(text,jsonb,text[]) SECURITY DEFINER`},
	} {
		t.Run(change.name, func(t *testing.T) {
			routeLedgerTestExec(t, admin, change.enable)
			defer routeLedgerTestExec(t, admin, change.restore)
			requireRetiredStartupRejected(t, readerConfig, collectorConfig, wal, scope, fence.ControllerID)
		})
	}

	reader := openSnapshotSQLForTest(t, readerConfig)
	collector := openSnapshotSQLForTest(t, collectorConfig)
	for role, pool := range map[string]*pgxpool.Pool{"edge": edge.pool, "reader": reader, "collector": collector} {
		t.Run(role+" raw storage", func(t *testing.T) {
			for _, sql := range []string{
				`SELECT snapshot FROM ONLY iori_route.retired_snapshots WHERE false`,
				`INSERT INTO iori_route.retired_snapshots (scope_key, snapshot_id, snapshot) SELECT '', '', '{}'::jsonb WHERE false`,
				`UPDATE ONLY iori_route.retired_snapshots SET snapshot = '{}'::jsonb WHERE false`,
				`DELETE FROM ONLY iori_route.retired_snapshots WHERE false`,
				`SELECT scope FROM ONLY iori_route.snapshot_access WHERE false`,
				`UPDATE ONLY iori_route.snapshot_access SET controller_id = NULL WHERE false`,
			} {
				_, err := pool.Exec(t.Context(), sql)
				requireSnapshotSQLDenied(t, sql, err)
			}
		})
	}
	for role, pool := range map[string]*pgxpool.Pool{"reader": reader, "collector": collector} {
		t.Run(role+" raw edge state", func(t *testing.T) {
			for _, sql := range []string{
				`SELECT scope FROM ONLY iori_route.routes WHERE false`,
				`UPDATE ONLY iori_route.routes SET edge_version = 1 WHERE false`,
				`SELECT backend FROM ONLY iori_route.requests WHERE false`,
				`UPDATE ONLY iori_route.requests SET completed = true WHERE false`,
			} {
				_, err := pool.Exec(t.Context(), sql)
				requireSnapshotSQLDenied(t, sql, err)
			}
		})
	}
	key, body := retiredScopeKeyForTest(t, scope)
	foreignKey, foreignBody := retiredScopeKeyForTest(t, foreign)
	const read = `SELECT count(*) FROM iori_route.read_retired($1, $2::jsonb, $3::text[])`
	readOwn := []any{key, body, []string{"foreign-proof"}}
	captureOwn := []any{key, body, query.Generation, query.Revision, query.RemovedAtRevision,
		query.TargetsDigest, "forbidden-capture", fence.ControllerID}
	for _, pool := range []*pgxpool.Pool{edge.pool, reader} {
		_, err := pool.Exec(ctx, captureRetiredSQLForTest, captureOwn...)
		requireSnapshotSQLDenied(t, pool.Config().ConnConfig.User+" capture function", err)
	}
	for _, pool := range []*pgxpool.Pool{edge.pool, collector} {
		_, err := pool.Exec(ctx, read, readOwn...)
		requireSnapshotSQLDenied(t, pool.Config().ConnConfig.User+" read function", err)
	}
	_, err := reader.Exec(ctx, read, foreignKey, foreignBody, []string{"foreign-proof"})
	requireSnapshotSQLDenied(t, "reader asking for foreign scope", err)
	_, err = collector.Exec(ctx, captureRetiredSQLForTest, foreignKey, foreignBody, foreignQuery.Generation, foreignQuery.Revision,
		foreignQuery.RemovedAtRevision, foreignQuery.TargetsDigest, "foreign-proof", fence.ControllerID)
	requireSnapshotSQLDenied(t, "collector asking for foreign scope", err)
	_, err = collector.Exec(ctx, captureRetiredSQLForTest, key, body, query.Generation, query.Revision, query.RemovedAtRevision,
		query.TargetsDigest, "forbidden-controller", "controller-b")
	requireSnapshotSQLDenied(t, "collector supplying a different controller", err)

	var count int
	if err := reader.QueryRow(ctx, read, foreignKey, body, []string{"foreign-proof"}).Scan(&count); err != nil || count != 0 {
		t.Fatalf("reader disclosed foreign evidence with bound JSON and foreign key: %d, %v", count, err)
	}
	var found bool
	if err := collector.QueryRow(ctx, captureRetiredSQLForTest+" IS NOT NULL", foreignKey, body, foreignQuery.Generation, foreignQuery.Revision,
		foreignQuery.RemovedAtRevision, foreignQuery.TargetsDigest, "foreign-proof", fence.ControllerID).Scan(&found); err != nil || found {
		t.Fatalf("collector accessed foreign evidence with bound JSON and foreign key: %t, %v", found, err)
	}
}

func testRetiredSnapshotCompletionLock(t *testing.T, admin *pgxpool.Pool, config *pgxpool.Config, edge *Store, wal *routeLedgerTestWAL) {
	t.Helper()
	scope := routeLedgerTestScope("snapshot-lock")
	first := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	backend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	activateRouteLedgerForTest(t, edge, scope, first)
	routeLedgerSwitchForTest(t, edge, scope, first, "lock-publish", []Backend{backend})
	finishing := routeLedgerAdmitForTest(t, edge, scope, first, "finishing", backend)
	remaining := routeLedgerAdmitForTest(t, edge, scope, first, "remaining", backend)
	second := first
	second.Revision = 2
	query := withdrawRouteForSnapshotTest(t, edge, scope, second)
	reader := routeLedgerSnapshotLoginForTest(t, admin, config, "lock_reader", scope, nil)
	collector := routeLedgerSnapshotLoginForTest(t, admin, config, "lock_collector", scope, &second.ControllerID)
	owner := openRetiredStoreForTest(t, reader, collector, wal, scope, second.ControllerID)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Pause Finish after it holds the route lock. The collector must wait for
	// that lock and then count requests using the state committed by Finish.
	blocker, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(ctx)
	key, _ := retiredScopeKeyForTest(t, scope)
	var blockerPID int32
	const lock = `SELECT pg_catalog.pg_backend_pid() FROM ONLY iori_route.requests
		WHERE scope_key = $1 AND request_id = $2 FOR UPDATE`
	if err := blocker.QueryRow(ctx, lock, key, finishing.RequestID).Scan(&blockerPID); err != nil {
		t.Fatalf("lock request in fixture: %v", err)
	}
	finished := make(chan error, 1)
	go func() { finished <- edge.Finish(ctx, scope, finishing) }()
	finishPID := waitForSnapshotTestLock(t, ctx, admin, config.ConnConfig.User, blockerPID)
	type outcome struct {
		snapshot RetiredSnapshot
		err      error
	}
	captured := make(chan outcome, 1)
	go func() {
		snapshot, err := owner.CaptureRetired(ctx, query, "while-finishing", second.ControllerID)
		captured <- outcome{snapshot, err}
	}()
	waitForSnapshotTestLock(t, ctx, admin, collector.ConnConfig.User, finishPID)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("unblock request completion: %v", err)
	}
	if err := <-finished; err != nil {
		t.Fatalf("finish request while capture is waiting: %v", err)
	}
	result := <-captured
	want := []Destination{{Backend: backend, InFlight: 1}}
	if result.err != nil || !reflect.DeepEqual(result.snapshot.Destinations, want) {
		t.Fatalf("capture did not see exactly one remaining request: %+v (%v)", result.snapshot, result.err)
	}
	if err := edge.Finish(ctx, scope, remaining); err != nil {
		t.Fatalf("finish remaining request: %v", err)
	}
	zero, err := owner.CaptureRetired(ctx, query, "after-all-finished", second.ControllerID)
	if err != nil || zero.Destinations == nil || len(zero.Destinations) != 0 || zero.EdgeVersion <= result.snapshot.EdgeVersion {
		t.Fatalf("capture after the final request finished: %+v (%v)", zero, err)
	}
}

func withdrawRouteForSnapshotTest(t *testing.T, edge *Store, scope Scope, fence Fence) RetiredQuery {
	t.Helper()
	activateRouteLedgerForTest(t, edge, scope, fence)
	version := routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.Withdraw(t.Context(), scope, fence, fence.Revision, version, "withdraw"); err != nil {
		t.Fatalf("withdraw snapshot fixture: %v", err)
	}
	return RetiredQuery{Scope: scope, Generation: fence.Generation, Revision: fence.Revision,
		RemovedAtRevision: fence.Revision, TargetsDigest: fence.TargetsDigest}
}

func openRetiredStoreForTest(t *testing.T, reader, collector *pgxpool.Config, wal *routeLedgerTestWAL, scope Scope, controller string) *RetiredStore {
	t.Helper()
	ledger, err := OpenRetired(t.Context(), reader, collector, wal, scope, controller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	return ledger
}

func requireRetiredStartupRejected(t *testing.T, reader, collector *pgxpool.Config, wal *routeLedgerTestWAL, scope Scope, controller string) {
	t.Helper()
	opened, err := OpenRetired(t.Context(), reader, collector, wal, scope, controller)
	if opened != nil {
		opened.Close()
	}
	if opened != nil || err == nil {
		t.Fatalf("incorrect database profile passed startup: %v", err)
	}
}

func openSnapshotSQLForTest(t *testing.T, config *pgxpool.Config) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.NewWithConfig(t.Context(), config.Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func retiredScopeKeyForTest(t *testing.T, scope Scope) (string, []byte) {
	t.Helper()
	key, body, err := hashedJSON("iori/route-scope/v1", scope)
	if err != nil {
		t.Fatal(err)
	}
	return key, body
}

func requireSnapshotSQLDenied(t *testing.T, operation string, err error) {
	t.Helper()
	requireSnapshotSQLState(t, operation, "42501", err)
}

func requireSnapshotSQLState(t *testing.T, operation, want string, err error) {
	t.Helper()
	var state *pgconn.PgError
	if !errors.As(err, &state) || state.Code != want {
		t.Fatalf("%s: expected SQLSTATE %s, got %v", operation, want, err)
	}
}

func waitForSnapshotTestLock(t *testing.T, ctx context.Context, admin *pgxpool.Pool, login string, blocker int32) int32 {
	t.Helper()
	const sql = `SELECT activity.pid FROM pg_catalog.pg_stat_activity AS activity
		WHERE activity.usename = $1 AND activity.wait_event_type = 'Lock' AND $2 = ANY(pg_catalog.pg_blocking_pids(activity.pid))`
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var pid int32
		err := admin.QueryRow(ctx, sql, login, blocker).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("waiting for %s to block on backend %d: %v", login, blocker, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s did not wait for backend %d: %v", login, blocker, ctx.Err())
		case <-ticker.C:
		}
	}
}
