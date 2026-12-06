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
	admin, config := vaultAttemptFixture(t)
	ctx := t.Context()
	wal := &attemptTestWAL{}
	open := func() *AttemptStore {
		t.Helper()
		ledger, err := OpenAttemptStore(ctx, config, wal, "install")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ledger.Close)
		return ledger
	}
	first, second := open(), open()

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

	t.Run("listener_login_cannot_edit_ledger", func(t *testing.T) {
		defer vaultAttemptSQL(t, admin, "REVOKE DELETE ON iori_vault_route.attempts FROM iori_d5_vault_route_login")
		vaultAttemptSQL(t, admin, "GRANT DELETE ON iori_vault_route.attempts TO iori_d5_vault_route_login")
		if ledger, err := OpenAttemptStore(t.Context(), config, wal, "install"); err == nil {
			ledger.Close()
			t.Fatal("login with direct ledger DELETE was admitted")
		}
	})

	t.Run("listener_login_cannot_assume_an_editor_role", func(t *testing.T) {
		defer vaultAttemptSQL(t, admin, "REVOKE iori_d5_vault_route_editor FROM iori_d5_vault_route_login")
		vaultAttemptSQL(t, admin, "GRANT DELETE ON iori_vault_route.attempts TO iori_d5_vault_route_editor")
		vaultAttemptSQL(t, admin, "GRANT iori_d5_vault_route_editor TO iori_d5_vault_route_login WITH INHERIT FALSE, SET TRUE")
		var inherited bool
		if err := admin.QueryRow(t.Context(), `SELECT has_table_privilege('iori_d5_vault_route_login',
			'iori_vault_route.attempts', 'DELETE')`).Scan(&inherited); err != nil || inherited {
			t.Fatalf("expected a SET-only role, got inherited=%t, err=%v", inherited, err)
		}
		if ledger, err := OpenAttemptStore(t.Context(), config, wal, "install"); err == nil {
			ledger.Close()
			t.Fatal("login with a SET-only ledger editor role was admitted")
		}
	})

	t.Run("WAL_requires_logged_tables", func(t *testing.T) {
		defer vaultAttemptSQL(t, admin, "ALTER TABLE iori_vault_route.attempts SET LOGGED")
		vaultAttemptSQL(t, admin, "ALTER TABLE iori_vault_route.attempts SET UNLOGGED")
		if ok, err := first.Consume(t.Context(), uuid.NewString(), time.Now().Add(2*time.Second)); ok || !errors.Is(err, errAttemptStore) {
			t.Fatalf("existing pool admitted an attempt on an unlogged table: ok=%t, err=%v", ok, err)
		}
		if ledger, err := OpenAttemptStore(t.Context(), config, wal, "install"); err == nil {
			ledger.Close()
			t.Fatal("unlogged replay ledger was admitted")
		}
	})
}

type attemptTestWAL struct{ reject atomic.Bool }

func (*attemptTestWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected PostgreSQL fixture")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "managed-vault-attempt-test"}, nil
}

func (f *attemptTestWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if f.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("test WAL confirmation unavailable")
	}
	return nil
}

func vaultAttemptFixture(t *testing.T) (*pgxpool.Pool, *pgxpool.Config) {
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
	vaultAttemptSQL(t, cluster, "CREATE ROLE iori_vault_route_runtime NOLOGIN")
	vaultAttemptSQL(t, cluster, "CREATE ROLE iori_d5_vault_route_login LOGIN IN ROLE iori_vault_route_runtime")
	vaultAttemptSQL(t, cluster, "CREATE ROLE iori_d5_vault_route_editor NOLOGIN")
	vaultAttemptSQL(t, cluster, "CREATE DATABASE iori_d5_vault_attempt_test")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, sql := range []string{"DROP DATABASE iori_d5_vault_attempt_test", "DROP ROLE iori_d5_vault_route_login",
			"DROP ROLE iori_d5_vault_route_editor", "DROP ROLE iori_vault_route_runtime"} {
			if _, err := cluster.Exec(cleanup, sql); err != nil {
				t.Error(err)
			}
		}
	})
	admin := open(parse("iori_dl01_admin", "iori_d5_vault_attempt_test"))
	migration, err := os.ReadFile("../../deploy/postgresql/20261207010000_vault_route_attempts.sql")
	if err != nil {
		t.Fatal(err)
	}
	vaultAttemptSQL(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
	vaultAttemptSQL(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
	vaultAttemptSQL(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_vault_route_runtime")
	return admin, parse("iori_d5_vault_route_login", "iori_d5_vault_attempt_test")
}

func vaultAttemptSQL(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}
