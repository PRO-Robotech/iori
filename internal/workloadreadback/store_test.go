// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadreadback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

func TestWorkloadSnapshotNanosecondRoundTrip(t *testing.T) {
	for _, instant := range []time.Time{
		time.Date(1, time.January, 1, 0, 0, 0, 1, time.UTC),
		time.Unix(-1, 999999999),
		time.Unix(0, 7),
		time.Date(2026, time.December, 4, 9, 26, 12, 345678901, time.UTC),
		time.Date(9999, time.December, 31, 23, 59, 59, 999999999, time.UTC),
	} {
		if got := instantFromNanoseconds(unixNanoseconds(instant)); !got.Equal(instant) || got.Location() != time.UTC {
			t.Errorf("time round trip: %s -> %s", instant, got)
		}
	}
}

func TestD6WorkloadSnapshotStore(t *testing.T) {
	admin, observer, config := workloadStoreFixture(t)
	ctx := t.Context()
	authority := &workloadFixtureAuthority{}
	plain := struct{ store.WALAuthority }{authority}
	if unscoped, err := OpenPostgresStore(ctx, config, plain); !errors.Is(err, errSnapshotStore) {
		if unscoped != nil {
			unscoped.Close()
		}
		t.Fatalf("snapshot store accepted a WAL authority without database contracts: %v", err)
	}
	writer, err := OpenPostgresStore(ctx, config, authority)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := OpenPostgresStore(ctx, config, authority)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	digest := "sha256:" + strings.Repeat("a", 64)
	selection := effectreadback.WorkloadSelection{
		InstallationID: "install",
		Scope: statusevidence.Scope{
			Address: store.Address{AccountID: "account", ProjectID: "project",
				ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"},
			AssignmentGeneration: 5, SpecRevision: 9, ProtectedTargetsDigest: digest,
		},
		TargetID: "workloads-alpha", ComponentID: "frontend", InstanceIDs: []string{"pod-b", "pod-a"},
	}
	var now time.Time
	if err := admin.QueryRow(ctx, "SELECT statement_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	point := now.UTC().Add(-time.Second).Truncate(time.Microsecond).Add(543 * time.Nanosecond)
	query := effectreadback.WorkloadSnapshotQuery{WorkloadSelection: selection, ObservedAt: point}
	put := func(t *testing.T, snapshot effectreadback.WorkloadSnapshot) {
		t.Helper()
		if err := writer.PutWorkloadSnapshot(t.Context(), snapshot); err != nil {
			t.Fatal(err)
		}
	}
	findOne := func(ctx context.Context, q effectreadback.WorkloadSnapshotQuery) (effectreadback.WorkloadSnapshot, error) {
		result, err := reader.FindWorkloadSnapshots(ctx, []effectreadback.WorkloadSnapshotQuery{q}, 4<<20)
		if err != nil {
			return effectreadback.WorkloadSnapshot{}, err
		}
		return result[0].WorkloadSnapshot, nil
	}
	find := func(t *testing.T, q effectreadback.WorkloadSnapshotQuery, expected string) effectreadback.WorkloadSnapshot {
		t.Helper()
		snapshot, err := findOne(t.Context(), q)
		if err != nil || snapshot.SnapshotID != expected {
			t.Fatalf("find snapshot %q: got %q, error=%v", expected, snapshot.SnapshotID, err)
		}
		return snapshot
	}
	var restrictedObserver bool
	if err := observer.QueryRow(ctx, `SELECT NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS relation
			WHERE relation.relnamespace = schema.oid AND relation.relname IN ('snapshots', 'retention')
			AND pg_catalog.has_any_column_privilege(session_user, relation.oid, 'SELECT'))
		FROM pg_catalog.pg_namespace AS schema WHERE schema.nspname = 'iori_workload_readback'`).Scan(&restrictedObserver); err != nil || !restrictedObserver {
		t.Fatalf("observer was not restricted to catalogs: %v", err)
	}
	publishObservation := func(ctx context.Context) (uint32, uint32, error) {
		databaseOID, loginOID, err := store.ObserveWorkloadSnapshotGrants(ctx, observer)
		if err != nil {
			authority.grants.Store(nil)
		} else {
			authority.grants.Store(&workloadFixtureGrants{databaseOID: databaseOID, loginOID: loginOID})
		}
		return databaseOID, loginOID, err
	}
	probe := query
	probe.ComponentID = "acl-drift"
	probeSnapshot := workloadSnapshotFixture(probe.WorkloadSelection, "acl-drift", point, point, true)
	requireUnavailable := func(t *testing.T) {
		t.Helper()
		if results, err := reader.FindWorkloadSnapshots(t.Context(), []effectreadback.WorkloadSnapshotQuery{query}, 4<<20); results != nil || !errors.Is(err, errSnapshotStore) {
			t.Fatalf("read without the snapshot WAL contract: %+v, %v", results, err)
		}
		if err := writer.PutWorkloadSnapshot(t.Context(), probeSnapshot); !errors.Is(err, errSnapshotStore) {
			t.Fatalf("write without the snapshot WAL contract: %v", err)
		}
	}
	requireUnavailable(t)
	databaseOID, loginOID, err := publishObservation(ctx)
	if err != nil || databaseOID == 0 || loginOID == 0 {
		t.Fatalf("restricted observer did not publish the snapshot contract: %d, %d, %v", databaseOID, loginOID, err)
	}

	t.Run("scope_and_closed_interval", func(t *testing.T) {
		find(t, query, "")
		snapshot := workloadSnapshotFixture(selection, "closed", point, point.Add(2*time.Nanosecond), true)
		put(t, snapshot)
		for _, delta := range []time.Duration{-time.Nanosecond, 0, 2 * time.Nanosecond, 3 * time.Nanosecond} {
			q := query
			q.ObservedAt = point.Add(delta)
			if delta < 0 || delta > 2*time.Nanosecond {
				find(t, q, "")
				continue
			}
			q.InstanceIDs = []string{"pod-a", "pod-b"}
			recovered := find(t, q, "closed")
			if !recovered.ValidFrom.Equal(snapshot.ValidFrom) || !recovered.ValidThrough.Equal(snapshot.ValidThrough) ||
				!recovered.MeasuredAt.Equal(snapshot.MeasuredAt) || !slices.Equal(recovered.InstanceIDs, q.InstanceIDs) {
				t.Fatalf("unchanged stored record required: %+v", recovered)
			}
		}
		mismatches := map[string]func(*effectreadback.WorkloadSnapshotQuery){
			"installation": func(q *effectreadback.WorkloadSnapshotQuery) { q.InstallationID = "another" },
			"account":      func(q *effectreadback.WorkloadSnapshotQuery) { q.Scope.Address.AccountID = "another" },
			"project":      func(q *effectreadback.WorkloadSnapshotQuery) { q.Scope.Address.ProjectID = "another" },
			"application":  func(q *effectreadback.WorkloadSnapshotQuery) { q.Scope.Address.ApplicationID = "iap-00000000000000012" },
			"environment":  func(q *effectreadback.WorkloadSnapshotQuery) { q.Scope.Address.EnvironmentID = "ien-00000000000000022" },
			"generation":   func(q *effectreadback.WorkloadSnapshotQuery) { q.Scope.AssignmentGeneration++ },
			"revision":     func(q *effectreadback.WorkloadSnapshotQuery) { q.Scope.SpecRevision++ },
			"digest": func(q *effectreadback.WorkloadSnapshotQuery) {
				q.Scope.ProtectedTargetsDigest = "sha256:" + strings.Repeat("b", 64)
			},
			"target":    func(q *effectreadback.WorkloadSnapshotQuery) { q.TargetID = "workloads-beta" },
			"component": func(q *effectreadback.WorkloadSnapshotQuery) { q.ComponentID = "backend" },
			"subset":    func(q *effectreadback.WorkloadSnapshotQuery) { q.InstanceIDs = []string{"pod-a"} },
			"different set": func(q *effectreadback.WorkloadSnapshotQuery) {
				q.InstanceIDs = []string{"pod-a", "pod-c"}
			},
		}
		for name, alter := range mismatches {
			t.Run(name, func(t *testing.T) {
				different := query
				alter(&different)
				find(t, different, "")
			})
		}
		put(t, snapshot) // Exact replay remains accepted.
		snapshot.MeasuredAt = snapshot.MeasuredAt.Add(time.Nanosecond)
		if err := writer.PutWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, ErrSnapshotConflict) {
			t.Fatalf("same ID must stay immutable: %v", err)
		}
	})

	t.Run("local_commit_and_exact_retry_require_remote_confirmation", func(t *testing.T) {
		at := point.Add(10 * time.Nanosecond)
		snapshot := workloadSnapshotFixture(selection, "locally-committed", at, at, true)
		q := effectreadback.WorkloadSnapshotQuery{WorkloadSelection: selection, ObservedAt: at}
		authority.unavailable.Store(true)
		defer authority.unavailable.Store(false)
		for _, attempt := range []string{"initial write", "exact replay"} {
			if err := writer.PutWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, errSnapshotStore) {
				t.Fatalf("%s with unavailable remote WAL: %v", attempt, err)
			}
		}
		var count int
		if err := admin.QueryRow(t.Context(), "SELECT count(*) FROM iori_workload_readback.snapshots WHERE snapshot_id = $1", snapshot.SnapshotID).
			Scan(&count); err != nil || count != 1 {
			t.Fatalf("expected one locally committed row, count=%d: %v", count, err)
		}
		unverified, err := findOne(t.Context(), q)
		if !errors.Is(err, errSnapshotStore) || unverified.SnapshotID != "" {
			t.Fatalf("local row exposed before remote WAL: %q, err=%v", unverified.SnapshotID, err)
		}
		authority.unavailable.Store(false)
		put(t, snapshot)
		find(t, q, snapshot.SnapshotID)
	})

	t.Run("overlap_consensus_and_stable_choice", func(t *testing.T) {
		q := query
		q.ComponentID = "gateway"
		wide := workloadSnapshotFixture(q.WorkloadSelection, "a-wide", point.Add(-time.Nanosecond), point.Add(2*time.Nanosecond), true)
		b := workloadSnapshotFixture(q.WorkloadSelection, "b", point, point.Add(time.Nanosecond), true)
		c := workloadSnapshotFixture(q.WorkloadSelection, "c", point.Add(-time.Nanosecond), point, true)
		c.InstanceIDs = []string{"pod-a", "pod-b"}
		c.Data = workloadSnapshotFixture(c.WorkloadSelection, c.SnapshotID, c.ValidFrom, c.ValidThrough, true).Data
		put(t, wide)
		put(t, c)
		put(t, b)
		find(t, q, b.SnapshotID)
		put(t, workloadSnapshotFixture(q.WorkloadSelection, "divergent", point.Add(-time.Nanosecond), point.Add(time.Nanosecond), false))
		find(t, q, "")
		q.ObservedAt = point.Add(2 * time.Nanosecond)
		find(t, q, wide.SnapshotID)
	})

	t.Run("batch_preserves_order_conflicts_and_wal_boundary", func(t *testing.T) {
		const count = 32
		queries := make([]effectreadback.WorkloadSnapshotQuery, count)
		for i := range queries {
			q := query
			q.ComponentID = fmt.Sprintf("batch-%02d", i)
			q.ObservedAt = point.Add(time.Millisecond)
			queries[i] = q
			if i != 9 {
				put(t, workloadSnapshotFixture(q.WorkloadSelection, q.ComponentID, q.ObservedAt, q.ObservedAt, true))
			}
			if i == 18 {
				put(t, workloadSnapshotFixture(q.WorkloadSelection, "batch-conflict", q.ObservedAt, q.ObservedAt, false))
			}
		}
		opened, confirmed := authority.opens.Load(), authority.confirms.Load()
		batch, err := reader.FindWorkloadSnapshots(t.Context(), queries, 4<<20)
		if err != nil || len(batch) != count {
			t.Fatalf("batch returned %d results: %v", len(batch), err)
		}
		if authority.opens.Load()-opened != 1 || authority.confirms.Load()-confirmed != 1 {
			t.Fatal("batch must have one primary approval and one remote confirmation")
		}
		for i, snapshot := range batch {
			want := queries[i].ComponentID
			if i == 9 || i == 18 {
				want = ""
			}
			if snapshot.SnapshotID != want || snapshot.Expired {
				t.Fatalf("selector %d: snapshot %q, want %q", i, snapshot.SnapshotID, want)
			}
		}
		budget := len(batch[0].Data)
		if found, err := reader.FindWorkloadSnapshots(t.Context(), queries, budget); found != nil ||
			!errors.Is(err, effectreadback.ErrWorkloadSnapshotBatchTooLarge) {
			t.Fatalf("over-budget batch returned %d snapshots: %v", len(found), err)
		}
		foreign := slices.Clone(queries)
		foreign[1].Scope.Address.ProjectID = "elsewhere"
		if found, err := reader.FindWorkloadSnapshots(t.Context(), foreign, 4<<20); found != nil || err == nil {
			t.Fatalf("mixed-project batch returned %d snapshots: %v", len(found), err)
		}
		authority.unavailable.Store(true)
		defer authority.unavailable.Store(false)
		if found, err := reader.FindWorkloadSnapshots(t.Context(), queries, 4<<20); found != nil || !errors.Is(err, errSnapshotStore) {
			t.Fatalf("unconfirmed whole batch returned %d snapshots: %v", len(found), err)
		}
	})

	t.Run("batch_reads_one_mvcc_snapshot", func(t *testing.T) {
		before := query
		before.ComponentID = "visible-before-admission"
		after := query
		after.ComponentID = "written-after-admission"
		put(t, workloadSnapshotFixture(before.WorkloadSelection, "before", point, point, true))
		hook := &workloadOpenHook{workloadFixtureAuthority: authority}
		batchReader, err := OpenPostgresStore(t.Context(), config, hook)
		if err != nil {
			t.Fatal(err)
		}
		defer batchReader.Close()
		hook.afterOpen = func() error {
			// A separate connection commits after the batch first sampled its
			// PostgreSQL session but before either selector could be queried.
			return writer.PutWorkloadSnapshot(t.Context(),
				workloadSnapshotFixture(after.WorkloadSelection, "after", point, point, true))
		}
		got, err := batchReader.FindWorkloadSnapshots(t.Context(), []effectreadback.WorkloadSnapshotQuery{before, after}, 4<<20)
		if err != nil || len(got) != 2 || got[0].SnapshotID != "before" || got[1].SnapshotID != "" {
			t.Fatalf("batch mixed database snapshots: %+v (%v)", got, err)
		}
		find(t, after, "after")
	})

	t.Run("concurrent_commit_different_meaning", func(t *testing.T) {
		q := query
		q.ComponentID = "race"
		first := workloadSnapshotFixture(q.WorkloadSelection, "contested", point, point, true)
		second := workloadSnapshotFixture(q.WorkloadSelection, "contested", point, point, false)
		ready := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-ready
			results <- writer.PutWorkloadSnapshot(t.Context(), first)
		}()
		go func() {
			<-ready
			results <- reader.PutWorkloadSnapshot(t.Context(), second)
		}()
		close(ready)
		a, b := <-results, <-results
		if !(a == nil && errors.Is(b, ErrSnapshotConflict) || b == nil && errors.Is(a, ErrSnapshotConflict)) {
			t.Fatalf("one committed meaning of ID: %v, %v", a, b)
		}
		find(t, q, first.SnapshotID)
	})

	t.Run("retention_and_role_boundary", func(t *testing.T) {
		const table = "iori_workload_readback.snapshots"
		stale := point.Add(-effectreadback.MinWorkloadSnapshotRetention)
		q := query
		q.ObservedAt = stale
		q.ComponentID = "old"
		expired := workloadSnapshotFixture(q.WorkloadSelection, "expired", stale, stale, true)
		if err := writer.PutWorkloadSnapshot(t.Context(), expired); !errors.Is(err, ErrSnapshotTooOld) {
			t.Fatalf("expired snapshot was not denied: %v", err)
		}
		find(t, q, "")
		assertExpired := func() {
			t.Helper()
			confirms := authority.confirms.Load()
			results, err := reader.FindWorkloadSnapshots(ctx, []effectreadback.WorkloadSnapshotQuery{q}, 4<<20)
			if err != nil || len(results) != 1 || !results[0].Expired || results[0].SnapshotID != "" ||
				len(results[0].Data) != 0 || authority.confirms.Load() != confirms+1 {
				t.Fatalf("expired selection must have a confirmed cutoff and no value: %+v, %v", results, err)
			}
		}
		assertExpired()
		authority.unavailable.Store(true)
		unconfirmed, err := reader.FindWorkloadSnapshots(ctx, []effectreadback.WorkloadSnapshotQuery{q}, 4<<20)
		authority.unavailable.Store(false)
		if unconfirmed != nil || !errors.Is(err, errSnapshotStore) {
			t.Fatalf("unconfirmed retention decision escaped: %+v, %v", unconfirmed, err)
		}
		inWindow := query
		inWindow.ComponentID = "missing"
		mixed, err := reader.FindWorkloadSnapshots(ctx, []effectreadback.WorkloadSnapshotQuery{q, inWindow, query}, 4<<20)
		if err != nil || len(mixed) != 3 || !mixed[0].Expired || mixed[1].Expired || mixed[1].SnapshotID != "" ||
			mixed[2].Expired || mixed[2].SnapshotID != "closed" {
			t.Fatalf("expired, absent and confirmed points must be distinct: %+v, %v", mixed, err)
		}
		// Seed expired rows as the fixture administrator without waiting two
		// minutes. The regular listener has no ability to disable this trigger.
		execWorkloadStoreSQL(t, admin, "ALTER TABLE "+table+" DISABLE TRIGGER admit_snapshot")
		execWorkloadStoreSQL(t, admin, `INSERT INTO `+table+` SELECT installation_id, account_id, project_id, application_id,
			environment_id, assignment_generation, spec_revision, protected_targets_digest, target_id, 'old',
			instance_key, instance_ids, expired_id, $1::text::numeric, $1::text::numeric, $1::text::numeric, data
			FROM `+table+` CROSS JOIN (VALUES ('expired-a'), ('expired-b')) AS expired(expired_id)
			WHERE snapshot_id = 'closed'`, unixNanoseconds(stale))
		execWorkloadStoreSQL(t, admin, "ALTER TABLE "+table+" ENABLE ALWAYS TRIGGER admit_snapshot")
		find(t, q, "")
		var removed int
		if err := admin.QueryRow(t.Context(), "SELECT iori_workload_readback.prune_expired_snapshots(1)").Scan(&removed); err != nil || removed != 1 {
			t.Fatalf("operator prune: removed=%d, %v", removed, err)
		}
		// Increasing the duration moves its time-based cutoff backward. The
		// persisted prune cutoff still excludes the expired row left by the batch.
		execWorkloadStoreSQL(t, admin, "UPDATE iori_workload_readback.retention SET minimum_ns = $1", (10 * time.Minute).Nanoseconds())
		assertExpired()
		find(t, q, "")
		if err := writer.PutWorkloadSnapshot(t.Context(), expired); !errors.Is(err, ErrSnapshotTooOld) {
			t.Fatalf("insert resumed behind persistent prune cutoff: %v", err)
		}
		if err := admin.QueryRow(t.Context(), "SELECT iori_workload_readback.prune_expired_snapshots(1)").Scan(&removed); err != nil || removed != 1 {
			t.Fatalf("operator prune remainder: removed=%d, %v", removed, err)
		}
		find(t, query, "closed")
		for _, statement := range []string{
			"UPDATE " + table + " SET data = '{}'::jsonb",
			"DELETE FROM " + table,
			"TRUNCATE " + table,
			"SELECT iori_workload_readback.prune_expired_snapshots(1)",
		} {
			if _, err := writer.pool.Exec(t.Context(), statement); err == nil {
				t.Errorf("restricted login unexpectedly ran %q", statement)
			}
		}
	})

	t.Run("existing_sessions_require_observed_contract", func(t *testing.T) {
		readerPID, writerPID := workloadStoreBackendPID(t, reader.pool), workloadStoreBackendPID(t, writer.pool)
		for _, scenario := range []struct{ name, drift, restore string }{
			{"missing_snapshot_insert", `REVOKE INSERT ON iori_workload_readback.snapshots FROM iori_workload_readback_runtime`,
				`GRANT INSERT ON iori_workload_readback.snapshots TO iori_workload_readback_runtime`},
			{"immutable_column_update", `GRANT UPDATE (data) ON iori_workload_readback.snapshots TO iori_workload_readback`,
				`REVOKE UPDATE (data) ON iori_workload_readback.snapshots FROM iori_workload_readback`},
			{"retention_column_insert", `GRANT INSERT (minimum_ns) ON iori_workload_readback.retention TO iori_workload_readback`,
				`REVOKE INSERT (minimum_ns) ON iori_workload_readback.retention FROM iori_workload_readback`},
			{"weakened_retention_constraint", `ALTER TABLE iori_workload_readback.retention
				DROP CONSTRAINT retention_minimum_ns_check,
				ADD CONSTRAINT retention_minimum_ns_check CHECK (minimum_ns >= 0)`,
				`ALTER TABLE iori_workload_readback.retention
				DROP CONSTRAINT retention_minimum_ns_check,
				ADD CONSTRAINT retention_minimum_ns_check CHECK (minimum_ns >= 128000000000)`},
			{"prune_execute", `GRANT EXECUTE ON FUNCTION iori_workload_readback.prune_expired_snapshots(integer) TO iori_workload_readback`,
				`REVOKE EXECUTE ON FUNCTION iori_workload_readback.prune_expired_snapshots(integer) FROM iori_workload_readback`},
			{"settable_privileged_role", `GRANT pg_read_all_data TO iori_workload_readback WITH INHERIT FALSE, SET TRUE`,
				`REVOKE pg_read_all_data FROM iori_workload_readback`},
			{"origin_only_admission_trigger", `ALTER TABLE iori_workload_readback.snapshots ENABLE TRIGGER admit_snapshot`,
				`ALTER TABLE iori_workload_readback.snapshots ENABLE ALWAYS TRIGGER admit_snapshot`},
			{"missing_admission_trigger", `DROP TRIGGER admit_snapshot ON iori_workload_readback.snapshots`,
				`CREATE TRIGGER admit_snapshot BEFORE INSERT ON iori_workload_readback.snapshots
					FOR EACH ROW EXECUTE FUNCTION iori_workload_readback.admit_snapshot();
				ALTER TABLE iori_workload_readback.snapshots ENABLE ALWAYS TRIGGER admit_snapshot`},
		} {
			t.Run(scenario.name, func(t *testing.T) {
				execWorkloadStoreSQL(t, admin, scenario.drift)
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if _, err := admin.Exec(ctx, scenario.restore, pgx.QueryExecModeSimpleProtocol); err != nil {
						t.Error(err)
					}
				})
				if db, login, err := publishObservation(t.Context()); err == nil || db != 0 || login != 0 {
					t.Fatalf("observer published a drifted snapshot contract: %d, %d, %v", db, login, err)
				}
				opened, err := OpenPostgresStore(t.Context(), config, authority)
				if err != nil {
					t.Fatalf("serving session did not open with drift confined to the observed contract: %v", err)
				}
				opened.Close()
				requireUnavailable(t)
			})
			if db, login, err := publishObservation(t.Context()); err != nil || db != databaseOID || login != loginOID {
				t.Fatalf("observer did not republish restored snapshot grants: %d, %d, %v", db, login, err)
			}
			find(t, query, "closed")
			if workloadStoreBackendPID(t, reader.pool) != readerPID || workloadStoreBackendPID(t, writer.pool) != writerPID {
				t.Fatal("serving pools replaced PostgreSQL sessions during contract drift")
			}
		}
		var count int
		if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM iori_workload_readback.snapshots WHERE snapshot_id = $1`, probeSnapshot.SnapshotID).
			Scan(&count); err != nil || count != 0 {
			t.Fatalf("writes without the observed contract reached the database: count=%d, %v", count, err)
		}
		put(t, probeSnapshot)
		find(t, probe, probeSnapshot.SnapshotID)
		if workloadStoreBackendPID(t, writer.pool) != writerPID {
			t.Fatal("writer recovered on a different PostgreSQL session")
		}
	})

	t.Run("retention_is_required_by_operations", func(t *testing.T) {
		const table = "iori_workload_readback.retention"
		readerPID, writerPID := workloadStoreBackendPID(t, reader.pool), workloadStoreBackendPID(t, writer.pool)
		var minimum int64
		var prunedBefore string
		if err := admin.QueryRow(t.Context(), "SELECT minimum_ns, pruned_before_ns::text FROM "+table+" WHERE version = 1").
			Scan(&minimum, &prunedBefore); err != nil {
			t.Fatal(err)
		}
		const restorePolicy = `INSERT INTO ` + table + ` (version, minimum_ns, pruned_before_ns)
			VALUES (1, $1, $2::text::numeric)
			ON CONFLICT (version) DO UPDATE SET minimum_ns = excluded.minimum_ns, pruned_before_ns = excluded.pruned_before_ns`
		const restoreCheck = `ALTER TABLE ` + table + ` ADD CONSTRAINT retention_minimum_ns_check CHECK (minimum_ns >= 128000000000)`
		opsProbe := query
		opsProbe.ComponentID = "retention-unavailable"
		newSnapshot := workloadSnapshotFixture(opsProbe.WorkloadSelection, "retention-unavailable", point, point, true)
		old := query
		old.ObservedAt = point.Add(-2 * time.Hour)
		queries := []effectreadback.WorkloadSnapshotQuery{query, old}
		assertOperationsUnavailable := func(t *testing.T) {
			t.Helper()
			// Keep the previously issued allowance to exercise the operation's
			// own policy check before any controller observation catches up.
			opened, err := OpenPostgresStore(t.Context(), config, authority)
			if err != nil {
				t.Fatalf("retention policy blocked connection authentication: %v", err)
			}
			opened.Close()
			before := authority.confirms.Load()
			if results, err := reader.FindWorkloadSnapshots(t.Context(), queries, 4<<20); results != nil || !errors.Is(err, errSnapshotStore) {
				t.Fatalf("unavailable policy produced a result or expiry: %+v, %v", results, err)
			}
			for _, snapshot := range []effectreadback.WorkloadSnapshot{newSnapshot, probeSnapshot} {
				if err := writer.PutWorkloadSnapshot(t.Context(), snapshot); !errors.Is(err, errSnapshotStore) {
					t.Fatalf("unavailable policy accepted or expired snapshot %q: %v", snapshot.SnapshotID, err)
				}
			}
			if authority.confirms.Load() != before {
				t.Fatal("an operation without the retention policy reached WAL confirmation")
			}
		}
		t.Run("missing_policy_row", func(t *testing.T) {
			t.Cleanup(func() {
				if _, err := admin.Exec(ctx, restorePolicy, minimum, prunedBefore); err != nil {
					t.Error(err)
				}
			})
			execWorkloadStoreSQL(t, admin, "DELETE FROM "+table+" WHERE version = 1")
			assertOperationsUnavailable(t)
		})
		t.Run("insufficient_retention", func(t *testing.T) {
			execWorkloadStoreSQL(t, admin, `ALTER TABLE `+table+` DROP CONSTRAINT retention_minimum_ns_check`)
			t.Cleanup(func() {
				if _, err := admin.Exec(ctx, restorePolicy, minimum, prunedBefore); err != nil {
					t.Error(err)
				}
				if _, err := admin.Exec(ctx, restoreCheck); err != nil {
					t.Error(err)
				}
			})
			execWorkloadStoreSQL(t, admin, "UPDATE "+table+" SET minimum_ns = 1 WHERE version = 1")
			assertOperationsUnavailable(t)
		})
		find(t, query, "closed")
		find(t, opsProbe, "")
		put(t, probeSnapshot)
		put(t, newSnapshot)
		find(t, opsProbe, newSnapshot.SnapshotID)
		if workloadStoreBackendPID(t, reader.pool) != readerPID || workloadStoreBackendPID(t, writer.pool) != writerPID {
			t.Fatal("serving pools replaced PostgreSQL sessions during retention recovery")
		}
	})

	t.Run("retention_includes_exact_cutoff", func(t *testing.T) {
		q := query
		q.ComponentID = "retention-edge"
		put(t, workloadSnapshotFixture(q.WorkloadSelection, "edge", point, point, true))
		// Fix the persisted cutoff ahead of the moving clock-based limit.
		// Keep the row physically present on both sides of the boundary.
		setCutoff := func(at time.Time) {
			t.Helper()
			execWorkloadStoreSQL(t, admin, `UPDATE iori_workload_readback.retention
				SET minimum_ns = $1, pruned_before_ns = $2::text::numeric WHERE version = 1`,
				(time.Hour).Nanoseconds(), unixNanoseconds(at))
		}
		setCutoff(point)
		absent := q
		absent.ComponentID = "retention-edge-missing"
		queries := []effectreadback.WorkloadSnapshotQuery{q, absent}
		results, err := reader.FindWorkloadSnapshots(ctx, queries, 4<<20)
		if err != nil || len(results) != 2 || results[0].Expired || results[0].SnapshotID != "edge" ||
			results[1].Expired || results[1].SnapshotID != "" {
			t.Fatalf("a point equal to the cutoff must remain eligible: %+v, %v", results, err)
		}
		setCutoff(point.Add(time.Nanosecond))
		before := authority.confirms.Load()
		results, err = reader.FindWorkloadSnapshots(ctx, queries, 4<<20)
		if err != nil || len(results) != 2 || !results[0].Expired || !results[1].Expired ||
			results[0].SnapshotID != "" || results[1].SnapshotID != "" || authority.confirms.Load() != before+1 {
			t.Fatalf("both points must expire after one WAL confirmation: %+v, %v", results, err)
		}
	})
}

func workloadStoreBackendPID(t *testing.T, db *pgxpool.Pool) int32 {
	t.Helper()
	var pid int32
	if err := db.QueryRow(t.Context(), `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

type workloadFixtureAuthority struct {
	unavailable atomic.Bool
	opens       atomic.Uint64
	confirms    atomic.Uint64
	grants      atomic.Pointer[workloadFixtureGrants]
}

type workloadFixtureGrants struct {
	databaseOID, loginOID uint32
}

func (*workloadFixtureAuthority) Open(context.Context, store.Primary) (store.WALApproval, error) {
	return store.WALApproval{}, store.ErrWALAuthorityUnavailable
}

func (*workloadFixtureAuthority) Confirm(context.Context, store.WALApproval, store.WALBoundary) error {
	return store.ErrWALAuthorityUnavailable
}

func (a *workloadFixtureAuthority) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	if contract != store.ContractWorkloadSnapshot || databaseOID == 0 || loginOID == 0 {
		return nil
	}
	return workloadScopedFixtureAuthority{workloadFixtureAuthority: a, requested: workloadFixtureGrants{databaseOID: databaseOID, loginOID: loginOID}}
}

type workloadScopedFixtureAuthority struct {
	*workloadFixtureAuthority
	requested workloadFixtureGrants
}

func (a workloadScopedFixtureAuthority) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if grants := a.grants.Load(); grants == nil || *grants != a.requested {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	a.opens.Add(1)
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected PostgreSQL fixture")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "managed-workload-fixture"}, nil
}

func (a workloadScopedFixtureAuthority) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if grants := a.grants.Load(); grants == nil || *grants != a.requested {
		return store.ErrWALAuthorityUnavailable
	}
	a.confirms.Add(1)
	if a.unavailable.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("fixture WAL confirmation unavailable")
	}
	return nil
}

type workloadOpenHook struct {
	*workloadFixtureAuthority
	afterOpen func() error
}

func (a *workloadOpenHook) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	scoped := a.workloadFixtureAuthority.ForDatabaseContract(contract, databaseOID, loginOID)
	if scoped == nil {
		return nil
	}
	return workloadScopedOpenHook{WALAuthority: scoped, afterOpen: a.afterOpen}
}

type workloadScopedOpenHook struct {
	store.WALAuthority
	afterOpen func() error
}

func (a workloadScopedOpenHook) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	approval, err := a.WALAuthority.Open(ctx, primary)
	if err != nil {
		return store.WALApproval{}, err
	}
	return approval, a.afterOpen()
}

func workloadSnapshotFixture(selection effectreadback.WorkloadSelection, snapshotID string, from, through time.Time, ready bool) effectreadback.WorkloadSnapshot {
	digest := "sha256:" + strings.Repeat("a", 64)
	instances := make([]map[string]any, 0, len(selection.InstanceIDs))
	for _, id := range selection.InstanceIDs {
		instances = append(instances, map[string]any{
			"instanceId": id, "podUid": id, "podResourceVersion": "201", "workloadUid": "owner-uid", "nodeUid": "node-uid",
			"containerId": "containerd://container-uid", "runtimeStateVersion": "epoch-8", "generation": "5", "revision": "9",
			"ready": ready, "imageDigest": digest, "runtimeImageDigest": digest,
			"platform":           map[string]string{"os": "linux", "architecture": "amd64", "variant": ""},
			"appliedFingerprint": digest, "launchPlanDigest": digest, "bindings": []string{},
		})
	}
	raw, _ := json.Marshal(map[string]any{"clusterId": "cluster-a", "namespaceUid": "ns-uid", "resourceVersion": "202", "instances": instances})
	return effectreadback.WorkloadSnapshot{WorkloadSelection: selection, SnapshotID: snapshotID,
		MeasuredAt: through.Add(time.Nanosecond), ValidFrom: from, ValidThrough: through, Data: raw}
}

func workloadStoreFixture(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database = "iori_d6_workload_snapshot_test"
	const admin = "iori_dl01_admin"
	const runtime = "iori_workload_readback"
	const observer = "iori_d6_snapshot_grants_observer"
	parse := func(role, db string) *pgxpool.Config {
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, role, db))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	connect := func(role, db string) *pgxpool.Pool {
		pool, err := pgxpool.NewWithConfig(ctx, parse(role, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := connect(admin, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	testpostgres.LockLogin(t, cluster.Config().ConnConfig, runtime)
	execWorkloadStoreSQL(t, cluster, `DO $group$
		BEGIN
			PERFORM pg_advisory_xact_lock(20261204090000);
			IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_workload_readback_runtime') THEN
				CREATE ROLE iori_workload_readback_runtime NOLOGIN;
			END IF;
		END
		$group$`)
	execWorkloadStoreSQL(t, cluster, "CREATE ROLE "+runtime+" LOGIN IN ROLE iori_workload_readback_runtime; CREATE ROLE "+observer+" LOGIN NOINHERIT", pgx.QueryExecModeSimpleProtocol)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, "DROP ROLE "+runtime+", "+observer); err != nil {
			t.Error(err)
		}
	})
	execWorkloadStoreSQL(t, cluster, "CREATE DATABASE "+database)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, "DROP DATABASE "+database); err != nil {
			t.Error(err)
		}
	})
	owner := connect(admin, database)
	migration, err := os.ReadFile("../../deploy/postgresql/20261204090000_workload_readback.sql")
	if err != nil {
		t.Fatal(err)
	}
	execWorkloadStoreSQL(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	execWorkloadStoreSQL(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	execWorkloadStoreSQL(t, owner, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_readback_runtime")
	config := parse(runtime, database)
	config.MaxConns = 1
	return owner, connect(observer, database), config
}

func execWorkloadStoreSQL(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}
