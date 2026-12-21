// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestD5VaultAttemptStore(t *testing.T) {
	admin, observer, routeConfig, workloadConfig := vaultAttemptFixture(t)
	wal := &attemptTestWAL{observer: observer}
	open := func(t *testing.T, config *pgxpool.Config, contract store.DatabaseContract) *AttemptStore {
		t.Helper()
		ledger, err := OpenAttemptStore(t.Context(), config, wal, "install", contract)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ledger.Close)
		return ledger
	}
	first := open(t, routeConfig, store.ContractVaultRoute)
	second := open(t, routeConfig, store.ContractVaultRoute)
	workload := open(t, workloadConfig, store.ContractVaultWorkloadGuard)

	assertObservation := func(t *testing.T, config *pgxpool.Config, contract store.DatabaseContract, available bool) {
		t.Helper()
		dbOID, loginOID, err := store.ObserveVaultRouteGrants(t.Context(), observer, contract)
		if !available {
			if err == nil || dbOID != 0 || loginOID != 0 {
				t.Fatalf("observer published invalid grants for %s: database=%d, login=%d, err=%v", contract, dbOID, loginOID, err)
			}
			return
		}
		var wantDB, wantLogin uint32
		if err := admin.QueryRow(t.Context(), `SELECT db.oid, role.oid
			FROM pg_catalog.pg_database AS db CROSS JOIN pg_catalog.pg_roles AS role
			WHERE db.datname = pg_catalog.current_database() AND role.rolname = $1`, config.ConnConfig.User).Scan(&wantDB, &wantLogin); err != nil {
			t.Fatal(err)
		}
		if err != nil || dbOID != wantDB || loginOID != wantLogin {
			t.Fatalf("observer grants for %s: database=%d, login=%d, err=%v, want database=%d, login=%d",
				contract, dbOID, loginOID, err, wantDB, wantLogin)
		}
	}
	backendPID := func(t *testing.T, ledger *AttemptStore) int32 {
		t.Helper()
		var pid int32
		if err := ledger.pool.QueryRow(t.Context(), "SELECT pg_catalog.pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	assertDenied := func(t *testing.T, ledger *AttemptStore, id string, deadline time.Time) {
		t.Helper()
		if ok, err := ledger.Consume(t.Context(), id, deadline); ok || !errors.Is(err, errAttemptStore) {
			t.Fatalf("existing pool authorized an attempt without the contract: ok=%t, err=%v", ok, err)
		}
		var exists bool
		if err := admin.QueryRow(t.Context(), `SELECT EXISTS (
			SELECT FROM iori_vault_route.attempts WHERE installation_id = 'install' AND attempt_id = $1::text::uuid
		)`, id).Scan(&exists); err != nil || exists {
			t.Fatalf("attempt SQL ran without a current contract: exists=%t, err=%v", exists, err)
		}
	}
	assertConsumed := func(t *testing.T, ledger *AttemptStore) {
		t.Helper()
		if ok, err := ledger.Consume(t.Context(), uuid.NewString(), time.Now().Add(2*time.Second)); !ok || err != nil {
			t.Fatalf("ready ledger could not consume an attempt: ok=%t, err=%v", ok, err)
		}
	}

	t.Run("restricted_observer_and_separate_contracts", func(t *testing.T) {
		var restricted bool
		if err := observer.QueryRow(t.Context(), `SELECT current_user = 'iori_wal_observer' AND session_user = current_user
			AND NOT pg_catalog.has_schema_privilege(current_user, ns.oid, 'USAGE, CREATE')
			AND NOT EXISTS (
				SELECT FROM pg_catalog.pg_proc AS proc WHERE proc.pronamespace = ns.oid
				AND pg_catalog.has_function_privilege(current_user, proc.oid, 'EXECUTE')
			)
			AND NOT EXISTS (
				SELECT FROM pg_catalog.pg_class AS rel WHERE rel.relnamespace = ns.oid AND rel.relkind = 'r'
				AND pg_catalog.has_table_privilege(current_user, rel.oid, 'SELECT, INSERT, UPDATE, DELETE')
			)
			FROM pg_catalog.pg_namespace AS ns WHERE ns.nspname = 'iori_vault_route'`).Scan(&restricted); err != nil || !restricted {
			t.Fatalf("WAL observer had access to the attempt ledger: restricted=%t, err=%v", restricted, err)
		}
		assertObservation(t, routeConfig, store.ContractVaultRoute, true)
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, true)
		assertObservation(t, routeConfig, store.DatabaseContract("unknown"), false)
		assertConsumed(t, workload)
	})

	t.Run("pool_requires_its_login_and_contract_authority", func(t *testing.T) {
		for _, invalid := range []struct {
			name     string
			config   *pgxpool.Config
			wal      store.WALAuthority
			contract store.DatabaseContract
		}{
			{"crossed logins", workloadConfig, wal, store.ContractVaultRoute},
			{"ordinary WAL authority", routeConfig, struct{ store.WALAuthority }{wal}, store.ContractVaultRoute},
		} {
			t.Run(invalid.name, func(t *testing.T) {
				ledger, err := OpenAttemptStore(t.Context(), invalid.config, invalid.wal, "install", invalid.contract)
				if ledger != nil {
					ledger.Close()
				}
				if ledger != nil || !errors.Is(err, errAttemptStore) {
					t.Fatalf("ineligible pool opened: err=%v", err)
				}
			})
		}
		config := routeConfig.Copy()
		config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "SET ROLE iori_vault_route_runtime")
			return err
		}
		if ledger, err := OpenAttemptStore(t.Context(), config, wal, "install", store.ContractVaultRoute); ledger != nil || !errors.Is(err, errAttemptStore) {
			if ledger != nil {
				ledger.Close()
			}
			t.Fatalf("pool with changed current_user opened: err=%v", err)
		}
	})

	t.Run("sibling_login_membership", func(t *testing.T) {
		vaultAttemptSQL(t, admin, "GRANT iori_vault_workload_guard TO iori_vault_route WITH INHERIT FALSE, SET TRUE")
		t.Cleanup(func() { vaultAttemptSQL(t, admin, "REVOKE iori_vault_workload_guard FROM iori_vault_route") })
		assertObservation(t, routeConfig, store.ContractVaultRoute, false)
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, true)
		assertDenied(t, first, uuid.NewString(), time.Now().Add(2*time.Second))
	})
	t.Run("one_replica_consumes", func(t *testing.T) {
		id, deadline := uuid.NewString(), time.Now().Add(2*time.Second)
		type result struct {
			ok  bool
			err error
		}
		results := make(chan result, 2)
		start := make(chan struct{})
		for _, replica := range []*AttemptStore{first, second} {
			go func() {
				<-start
				ok, err := replica.Consume(t.Context(), id, deadline)
				results <- result{ok, err}
			}()
		}
		close(start)
		a, b := <-results, <-results
		if a.err != nil || b.err != nil || a.ok == b.ok {
			t.Fatalf("expected one durable consumer, got %+v and %+v", a, b)
		}
	})

	t.Run("lost_WAL_confirmation_cannot_authorize", func(t *testing.T) {
		id, deadline := uuid.NewString(), time.Now().Add(2*time.Second)
		wal.reject.Store(true)
		t.Cleanup(func() { wal.reject.Store(false) })
		if ok, err := first.Consume(t.Context(), id, deadline); ok || !errors.Is(err, errAttemptStore) {
			t.Fatalf("unconfirmed commit allowed the attempt: ok=%t, err=%v", ok, err)
		}
		wal.reject.Store(false)
		if ok, err := second.Consume(t.Context(), id, deadline); ok || err != nil {
			t.Fatalf("same proof replayed after local commit: ok=%t, err=%v", ok, err)
		}
		if ok, err := second.Consume(t.Context(), uuid.NewString(), deadline); !ok || err != nil {
			t.Fatalf("fresh proof should still be eligible: ok=%t, err=%v", ok, err)
		}
	})

	t.Run("listener_login_cannot_edit_ledger", func(t *testing.T) {
		pid := backendPID(t, first)
		const revoke = "REVOKE DELETE ON iori_vault_route.attempts FROM iori_vault_route"
		t.Cleanup(func() { vaultAttemptSQL(t, admin, revoke) })
		vaultAttemptSQL(t, admin, "GRANT DELETE ON iori_vault_route.attempts TO iori_vault_route")

		assertObservation(t, routeConfig, store.ContractVaultRoute, false)
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, true)
		assertDenied(t, first, uuid.NewString(), time.Now().Add(2*time.Second))
		if got := backendPID(t, first); got != pid {
			t.Fatalf("expected denial on the already-open backend %d, got %d", pid, got)
		}
		// Opening an application connection checks its session, so the same
		// revoked contract must deny consumption through a newly opened pool.
		assertDenied(t, open(t, routeConfig, store.ContractVaultRoute), uuid.NewString(), time.Now().Add(2*time.Second))
		assertConsumed(t, workload)

		vaultAttemptSQL(t, admin, revoke)
		assertObservation(t, routeConfig, store.ContractVaultRoute, true)
		assertConsumed(t, first)
		if got := backendPID(t, first); got != pid {
			t.Fatalf("expected recovery on the already-open backend %d, got %d", pid, got)
		}
	})

	t.Run("listener_login_cannot_assume_an_editor_role", func(t *testing.T) {
		vaultAttemptSQL(t, admin, "GRANT DELETE ON iori_vault_route.attempts TO iori_d5_vault_route_editor")
		vaultAttemptSQL(t, admin, "GRANT iori_d5_vault_route_editor TO iori_vault_route WITH INHERIT FALSE, SET TRUE")
		t.Cleanup(func() {
			vaultAttemptSQL(t, admin, "REVOKE iori_d5_vault_route_editor FROM iori_vault_route")
			vaultAttemptSQL(t, admin, "REVOKE DELETE ON iori_vault_route.attempts FROM iori_d5_vault_route_editor")
		})
		var setOnly bool
		if err := admin.QueryRow(t.Context(), `SELECT pg_catalog.pg_has_role('iori_vault_route', 'iori_d5_vault_route_editor', 'SET')
			AND NOT pg_catalog.has_table_privilege('iori_vault_route', 'iori_vault_route.attempts', 'DELETE')`).Scan(&setOnly); err != nil || !setOnly {
			t.Fatalf("expected a SET-only role, got setOnly=%t, err=%v", setOnly, err)
		}
		assertObservation(t, routeConfig, store.ContractVaultRoute, false)
		assertDenied(t, first, uuid.NewString(), time.Now().Add(2*time.Second))
	})

	t.Run("workload_guard_cannot_run_prune", func(t *testing.T) {
		const revoke = "REVOKE EXECUTE ON FUNCTION iori_vault_route.prune_attempts(integer) FROM iori_vault_workload_guard"
		t.Cleanup(func() { vaultAttemptSQL(t, admin, revoke) })
		vaultAttemptSQL(t, admin, "GRANT EXECUTE ON FUNCTION iori_vault_route.prune_attempts(integer) TO iori_vault_workload_guard")
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, false)
		assertObservation(t, routeConfig, store.ContractVaultRoute, true)
		assertDenied(t, workload, uuid.NewString(), time.Now().Add(2*time.Second))
		assertConsumed(t, second)

		vaultAttemptSQL(t, admin, revoke)
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, true)
		assertConsumed(t, workload)
	})

	t.Run("WAL_requires_logged_tables", func(t *testing.T) {
		const restore = "ALTER TABLE iori_vault_route.attempts SET LOGGED"
		t.Cleanup(func() { vaultAttemptSQL(t, admin, restore) })
		vaultAttemptSQL(t, admin, "ALTER TABLE iori_vault_route.attempts SET UNLOGGED")
		assertObservation(t, routeConfig, store.ContractVaultRoute, false)
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, false)
		assertDenied(t, first, uuid.NewString(), time.Now().Add(2*time.Second))

		vaultAttemptSQL(t, admin, restore)
		assertObservation(t, routeConfig, store.ContractVaultRoute, true)
		assertObservation(t, workloadConfig, store.ContractVaultWorkloadGuard, true)
		assertConsumed(t, first)
	})

	t.Run("prune_and_clock_rollback", func(t *testing.T) {
		id := uuid.NewString()
		vaultAttemptSQL(t, admin, `INSERT INTO iori_vault_route.attempts (installation_id, attempt_id, expires_at)
			VALUES ('install', $1::text::uuid, clock_timestamp() - interval '2 minutes')`, id)
		var removed int
		if err := admin.QueryRow(t.Context(), "SELECT iori_vault_route.prune_attempts(1)").Scan(&removed); err != nil || removed != 1 {
			t.Fatalf("prune one expired record: removed=%d, err=%v", removed, err)
		}
		deadline := time.Now().Add(2 * time.Second)
		// Emulate the database wall clock returning behind the published cutoff.
		cutoff := deadline.Add(time.Second).Truncate(time.Microsecond)
		vaultAttemptSQL(t, admin, "UPDATE iori_vault_route.retention SET pruned_through = $1", cutoff)
		vaultAttemptSQL(t, admin, "SELECT iori_vault_route.prune_attempts(1)")
		var still time.Time
		if err := admin.QueryRow(t.Context(), "SELECT pruned_through FROM iori_vault_route.retention").Scan(&still); err != nil || !cutoff.Equal(still) {
			t.Fatalf("prune moved the replay cutoff backwards: cutoff=%s, err=%v", still, err)
		}
		if !time.Now().Before(deadline) {
			t.Fatal("deadline elapsed while arranging replay control")
		}
		if ok, err := second.Consume(t.Context(), id, deadline); ok || err != nil {
			t.Fatalf("pruned proof reopened behind the cutoff: ok=%t, err=%v", ok, err)
		}
	})
}

type attemptTestWAL struct {
	observer store.QueryRower
	reject   atomic.Bool
}

func (*attemptTestWAL) Open(context.Context, store.Primary) (store.WALApproval, error) {
	return store.WALApproval{}, errors.New("attempt store used unscoped WAL authority")
}

func (*attemptTestWAL) Confirm(context.Context, store.WALApproval, store.WALBoundary) error {
	return errors.New("attempt store used unscoped WAL authority")
}

func (f *attemptTestWAL) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	if databaseOID == 0 || loginOID == 0 || (contract != store.ContractVaultRoute && contract != store.ContractVaultWorkloadGuard) {
		return nil
	}
	return attemptContractTestWAL{authority: f, contract: contract, databaseOID: databaseOID, loginOID: loginOID}
}

type attemptContractTestWAL struct {
	authority             *attemptTestWAL
	contract              store.DatabaseContract
	databaseOID, loginOID uint32
}

func (f attemptContractTestWAL) check(ctx context.Context) error {
	db, login, err := store.ObserveVaultRouteGrants(ctx, f.authority.observer, f.contract)
	if err != nil || db != f.databaseOID || login != f.loginOID {
		return errors.New("test database contract is unavailable")
	}
	return nil
}

func (f attemptContractTestWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected PostgreSQL fixture")
	}
	if err := f.check(ctx); err != nil {
		return store.WALApproval{}, err
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "managed-vault-attempt-test"}, nil
}

func (f attemptContractTestWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if f.authority.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("test WAL confirmation unavailable")
	}
	return f.check(ctx)
}

func vaultAttemptFixture(t *testing.T) (admin, observer *pgxpool.Pool, route, workload *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	parse := func(role, db string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, role, db))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	open := func(config *pgxpool.Config) *pgxpool.Pool {
		t.Helper()
		pool, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := open(parse("iori_dl01_admin", "postgres"))
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	for _, role := range []struct{ name, attributes string }{
		{"iori_vault_route_runtime", "NOLOGIN NOINHERIT"},
		{"iori_vault_route", "LOGIN INHERIT IN ROLE iori_vault_route_runtime"},
		{"iori_vault_workload_guard", "LOGIN INHERIT IN ROLE iori_vault_route_runtime"},
		{"iori_wal_observer", "LOGIN NOINHERIT"},
		{"iori_d5_vault_route_editor", "NOLOGIN"},
	} {
		vaultAttemptSQL(t, cluster, "CREATE ROLE "+role.name+" "+role.attributes)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cluster.Exec(ctx, "DROP ROLE "+role.name); err != nil {
				t.Error(err)
			}
		})
	}
	const database = "iori_d5_vault_attempt_test"
	vaultAttemptSQL(t, cluster, "CREATE DATABASE "+database)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(ctx, "DROP DATABASE "+database); err != nil {
			t.Error(err)
		}
	})
	admin = open(parse("iori_dl01_admin", database))
	vaultAttemptSQL(t, admin, "REVOKE CONNECT, TEMPORARY ON DATABASE "+database+" FROM PUBLIC")
	vaultAttemptSQL(t, admin, "GRANT CONNECT ON DATABASE "+database+" TO iori_vault_route_runtime, iori_wal_observer")
	migration, err := os.ReadFile("../../deploy/postgresql/20261207010000_vault_route_attempts.sql")
	if err != nil {
		t.Fatal(err)
	}
	vaultAttemptSQL(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
	vaultAttemptSQL(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
	vaultAttemptSQL(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_vault_route_runtime")
	observer = open(parse("iori_wal_observer", database))
	route, workload = parse("iori_vault_route", database), parse("iori_vault_workload_guard", database)
	route.MaxConns, workload.MaxConns = 1, 1
	return admin, observer, route, workload
}

func vaultAttemptSQL(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}
