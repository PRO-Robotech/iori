// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (a *migrationFixtureWAL) publication(contract store.DatabaseContract) *atomic.Pointer[store.WALScope] {
	switch contract {
	case store.ContractJobMigration:
		return &a.writer
	case store.ContractJobMigrationReader:
		return &a.reader
	default:
		return nil
	}
}

func (a *migrationFixtureWAL) publish(ctx context.Context, contract store.DatabaseContract) (store.WALScope, error) {
	published := a.publication(contract)
	if published == nil {
		return store.WALScope{}, store.ErrWALAuthorityUnavailable
	}
	observe := store.ObserveJobMigrationGrants
	if contract == store.ContractJobMigrationReader {
		observe = store.ObserveJobMigrationReaderGrants
	}
	database, login, err := observe(ctx, a.observer)
	if err != nil {
		published.Store(nil)
		return store.WALScope{}, err
	}
	scope := store.WALScope{Contract: contract, DatabaseOID: database, LoginOID: login}
	published.Store(&scope)
	return scope, nil
}

func (a *migrationFixtureWAL) ForDatabaseContract(contract store.DatabaseContract, database, login uint32) store.WALAuthority {
	published := a.publication(contract)
	if published == nil || database == 0 || login == 0 {
		return nil
	}
	return migrationFixtureScopedWAL{wal: a, published: published, scope: store.WALScope{
		Contract: contract, DatabaseOID: database, LoginOID: login,
	}}
}

type migrationFixtureScopedWAL struct {
	wal       *migrationFixtureWAL
	published *atomic.Pointer[store.WALScope]
	scope     store.WALScope
}

func (a migrationFixtureScopedWAL) current() bool {
	scope := a.published.Load()
	return scope != nil && *scope == a.scope
}

func (a migrationFixtureScopedWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if !a.current() {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	approval, err := a.wal.Open(ctx, primary)
	approval.Scope = a.scope
	return approval, err
}

func (a migrationFixtureScopedWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if !a.current() || approval.Scope != a.scope {
		return store.ErrWALAuthorityUnavailable
	}
	return a.wal.Confirm(ctx, approval, boundary)
}

func checkMigrationJournalPublications(t *testing.T, admin *pgxpool.Pool, writeCfg, readCfg *pgxpool.Config,
	wal *migrationFixtureWAL, writer *CNPGMigrationLeasePostgres, reader *CNPGMigrationLeaseReaderPostgres,
	request CNPGMigrationLeaseRequest, writeScope, readScope store.WALScope,
) {
	t.Helper()
	ctx := t.Context()
	backendPID := func(t *testing.T, pool *pgxpool.Pool) int32 {
		t.Helper()
		var pid int32
		if err := pool.QueryRow(t.Context(), `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	initialWritePID := backendPID(t, writer.pool)
	initialReadPID := backendPID(t, reader.journal.pool)
	want, err := reader.ReadLease(ctx, request)
	if err != nil || !want.Valid() {
		t.Fatal("expected an installed exact lease read", err)
	}
	checkOperations := func(t *testing.T, writeDrift, readDrift bool) {
		t.Helper()
		rows, err := writer.FindRevocable(t.Context(), 1)
		if writeDrift {
			if rows != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("writer accepted an operation with no matching publication: %v", err)
			}
		} else if err != nil {
			t.Fatal("writer rejected an operation with a matching publication", err)
		}
		got, err := reader.ReadLease(t.Context(), request)
		if readDrift {
			if got.Valid() || !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("reader released a lease with no matching publication: %v", err)
			}
		} else if err != nil || got != want {
			t.Fatalf("reader did not confirm the same lease: %+v, %v", got, err)
		}
		if backendPID(t, writer.pool) != initialWritePID || backendPID(t, reader.journal.pool) != initialReadPID {
			t.Fatal("journal did not keep the original PostgreSQL sessions")
		}
	}
	publish := func(t *testing.T, want store.WALScope, drift bool) {
		t.Helper()
		got, err := wal.publish(t.Context(), want.Contract)
		if drift {
			if err == nil || got != (store.WALScope{}) {
				t.Fatalf("controller published a drifted %s contract: %+v, %v", want.Contract, got, err)
			}
		} else if err != nil || got != want {
			t.Fatalf("controller rejected the installed %s contract: %+v, %v", want.Contract, got, err)
		}
	}
	checkNewPools := func(t *testing.T) {
		t.Helper()
		opens, confirms := wal.opens.Load(), wal.confirms.Load()
		w, err := OpenCNPGMigrationLeasePostgres(t.Context(), writeCfg, wal)
		if err != nil {
			t.Fatal("writer pool inspected the installation", err)
		}
		defer w.Close()
		r, err := OpenCNPGMigrationLeaseReaderPostgres(t.Context(), readCfg, wal)
		if err != nil {
			t.Fatal("reader pool inspected the installation", err)
		}
		defer r.Close()
		if wal.opens.Load() != opens || wal.confirms.Load() != confirms {
			t.Fatal("opening fresh pools requested a WAL approval")
		}
	}
	exec := func(t *testing.T, sql string) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	for _, change := range []struct {
		name, apply, restore  string
		writeDrift, readDrift bool
	}{
		{"reader table grant", "GRANT SELECT ON iori_job_migration.leases TO iori_job_migration_reader",
			"REVOKE SELECT ON iori_job_migration.leases FROM iori_job_migration_reader", false, true},
		{"writer column grant", "GRANT UPDATE (phase) ON iori_job_migration.leases TO iori_job_migration",
			"REVOKE UPDATE (phase) ON iori_job_migration.leases FROM iori_job_migration", true, false},
		{"writer role membership", "GRANT iori_runtime TO iori_job_migration",
			"REVOKE iori_runtime FROM iori_job_migration", true, false},
		{"reader schema access", "REVOKE USAGE ON SCHEMA iori_job_migration FROM iori_job_migration_read",
			"GRANT USAGE ON SCHEMA iori_job_migration TO iori_job_migration_read", false, true},
		{"function search path", "ALTER FUNCTION iori_job_migration.revocable(integer) RESET search_path",
			"ALTER FUNCTION iori_job_migration.revocable(integer) SET search_path TO pg_catalog, pg_temp", true, true},
		{"public function grant", "GRANT EXECUTE ON FUNCTION iori_job_migration.revocable(integer) TO PUBLIC",
			"REVOKE EXECUTE ON FUNCTION iori_job_migration.revocable(integer) FROM PUBLIC", true, true},
		{"journal trigger", `CREATE TRIGGER fixture_update BEFORE UPDATE ON iori_job_migration.leases
			FOR EACH ROW EXECUTE FUNCTION pg_catalog.suppress_redundant_updates_trigger()`,
			"DROP TRIGGER fixture_update ON iori_job_migration.leases", true, true},
	} {
		t.Run(change.name, func(t *testing.T) {
			exec(t, change.apply)
			restored := false
			t.Cleanup(func() {
				if !restored {
					exec(t, change.restore)
				}
			})
			publish(t, writeScope, change.writeDrift)
			publish(t, readScope, change.readDrift)
			checkOperations(t, change.writeDrift, change.readDrift)
			checkNewPools(t)
			exec(t, change.restore)
			restored = true
			publish(t, writeScope, false)
			publish(t, readScope, false)
			checkOperations(t, false, false)
		})
	}

	t.Run("reader cannot use the writer login OID", func(t *testing.T) {
		wrongLogin := readScope
		wrongLogin.LoginOID = writeScope.LoginOID
		wal.reader.Store(&wrongLogin)
		t.Cleanup(func() { wal.reader.Store(&readScope) })
		checkOperations(t, false, true)
		publish(t, readScope, false)
		checkOperations(t, false, false)
	})

	t.Run("serving session must preserve its authenticated search path", func(t *testing.T) {
		if _, err := writer.pool.Exec(ctx, `SET search_path TO public`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := writer.pool.Exec(ctx, `SET search_path TO pg_catalog, pg_temp`); err != nil {
				t.Error(err)
				return
			}
			if _, err := writer.FindRevocable(ctx, 1); err != nil {
				t.Error("writer did not recover after restoring the session search path", err)
			}
		})
		checkOperations(t, true, false)
	})
}
