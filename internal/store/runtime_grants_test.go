// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRuntimeContractCoversEmbeddedMigrationPrefix(t *testing.T) {
	digest := runtimeMigrationDigest()
	if got := hex.EncodeToString(digest[:]); got != runtimeSchemaID {
		t.Fatalf("runtime admission must cover all %d embedded migrations, got %s, want %s", len(migrations), runtimeSchemaID, got)
	}
}

func TestObserveRuntimeLoginPostgres(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	if !filepath.IsAbs(socket) {
		t.Fatal("IORI_DL01_SOCKET must name an absolute Unix socket directory")
	}
	const (
		database      = "iori_api_readiness_test"
		adminLogin    = "iori_dl01_admin"
		migratorLogin = "iori_readiness_test_migrate"
		ordinaryLogin = "iori_readiness_test_api"
		reportLogin   = "iori_readiness_test_report"
		observerLogin = "iori_wal_observer"
	)
	ctx := t.Context()
	cluster := runtimeReadinessFixturePool(t, socket, adminLogin, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	createRole := func(role, attrs string, shared bool) {
		t.Helper()
		if shared {
			var exists bool
			if err := cluster.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists {
				return
			}
		}
		identifier := pgx.Identifier{role}.Sanitize()
		reservationFixtureExec(t, cluster, "CREATE ROLE "+identifier+" "+attrs)
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cluster.Exec(cleanup, "DROP ROLE "+identifier); err != nil {
				t.Errorf("remove fixture role %s: %v", role, err)
			}
		})
	}
	for _, group := range []string{"iori_owner", "iori_runtime", "iori_resolver", "iori_barrier_verifier"} {
		createRole(group, "NOLOGIN NOBYPASSRLS", true)
	}
	createRole(observerLogin, "LOGIN NOINHERIT", true)
	createRole(migratorLogin, "LOGIN INHERIT", false)
	createRole(ordinaryLogin, "LOGIN INHERIT", false)
	createRole(reportLogin, "LOGIN INHERIT", false)
	createRole("iori_readiness_test_bypass", "NOLOGIN BYPASSRLS", false)
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_api_readiness_test OWNER iori_readiness_test_migrate`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_api_readiness_test`); err != nil {
			t.Errorf("remove runtime readiness fixture database: %v", err)
		}
	})
	admin := runtimeReadinessFixturePool(t, socket, adminLogin, database)
	reservationFixtureExec(t, admin, `GRANT iori_owner, iori_resolver TO iori_readiness_test_migrate;
		GRANT iori_runtime TO iori_readiness_test_api, iori_readiness_test_report;
		GRANT iori_barrier_verifier TO iori_readiness_test_report;
		ALTER DEFAULT PRIVILEGES FOR ROLE iori_owner GRANT CREATE ON SCHEMAS TO iori_resolver;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_readiness_test_migrate WITH GRANT OPTION;
		REVOKE CONNECT, TEMPORARY ON DATABASE iori_api_readiness_test FROM PUBLIC;
		GRANT CONNECT ON DATABASE iori_api_readiness_test TO iori_runtime, iori_wal_observer`)
	migrator := runtimeReadinessFixturePool(t, socket, migratorLogin, database)
	if err := Migrate(ctx, migrator); err != nil {
		t.Fatalf("apply the Iori migrations: %v", err)
	}
	observer := runtimeReadinessFixturePool(t, socket, observerLogin, database)
	ordinary := runtimeReadinessFixturePool(t, socket, ordinaryLogin, database)
	reporter := runtimeReadinessFixturePool(t, socket, reportLogin, database)
	for pool, want := range map[*pgxpool.Pool]bool{ordinary: false, reporter: true} {
		var got bool
		if err := pool.QueryRow(ctx, `SELECT iori.is_barrier_verifier()`).Scan(&got); err != nil || got != want {
			t.Fatalf("real barrier verifier role: got=%t want=%t err=%v", got, want, err)
		}
	}
	var databaseOID, ordinaryOID, reportOID uint32
	if err := admin.QueryRow(ctx, `SELECT db.oid, ordinary.oid, reporter.oid
		FROM pg_catalog.pg_database AS db CROSS JOIN pg_catalog.pg_roles AS ordinary CROSS JOIN pg_catalog.pg_roles AS reporter
		WHERE db.datname = pg_catalog.current_database() AND ordinary.rolname = $1 AND reporter.rolname = $2`,
		ordinaryLogin, reportLogin).Scan(&databaseOID, &ordinaryOID, &reportOID); err != nil {
		t.Fatal(err)
	}
	assertObserved := func(t *testing.T, q QueryRower, db, login string, report bool, wantLogin uint32) {
		t.Helper()
		gotDB, gotLogin, err := ObserveRuntimeLogin(t.Context(), q, db, login, report)
		if wantLogin == 0 {
			if gotDB != 0 || gotLogin != 0 || err == nil {
				t.Fatalf("observation admitted %s/%s (report %t): db=%d login=%d err=%v", db, login, report, gotDB, gotLogin, err)
			}
			return
		}
		if gotDB != databaseOID || gotLogin != wantLogin || err != nil {
			t.Fatalf("observation rejected %s/%s (report %t): db=%d login=%d err=%v", db, login, report, gotDB, gotLogin, err)
		}
	}
	assertObserved(t, observer, database, ordinaryLogin, false, ordinaryOID)
	assertObserved(t, observer, database, reportLogin, true, reportOID)
	assertObserved(t, observer, database, ordinaryLogin, true, 0)
	assertObserved(t, observer, database, reportLogin, false, 0)
	assertObserved(t, observer, database, adminLogin, false, 0)
	assertObserved(t, observer, "iori", ordinaryLogin, false, 0)

	var leastPrivilege bool
	if err := admin.QueryRow(ctx, `SELECT
		pg_catalog.has_schema_privilege('iori_wal_observer', 'iori_api_readiness', 'USAGE')
		AND NOT pg_catalog.has_schema_privilege('iori_wal_observer', 'iori_api_readiness', 'CREATE')
		AND NOT pg_catalog.has_schema_privilege('iori_wal_observer', 'iori', 'USAGE, CREATE')
		AND NOT pg_catalog.has_schema_privilege('iori_resolver', 'iori_api_readiness', 'USAGE, CREATE')
		AND NOT pg_catalog.has_schema_privilege('iori_runtime', 'iori_api_readiness', 'USAGE, CREATE')
		AND NOT pg_catalog.has_table_privilege('iori_wal_observer', 'iori.schema_migrations', 'SELECT, INSERT, UPDATE, DELETE')
        AND NOT pg_catalog.has_table_privilege('iori_wal_observer', 'iori_api_readiness.schema_migrations', 'INSERT, UPDATE, DELETE')
		AND NOT pg_catalog.has_table_privilege('iori_runtime', 'iori.schema_migrations', 'SELECT')
		AND NOT pg_catalog.has_table_privilege('iori_resolver', 'iori_api_readiness.schema_migrations', 'SELECT')`).Scan(&leastPrivilege); err != nil || !leastPrivilege {
		t.Fatalf("migration installed excess privileges: %v", err)
	}
	_, err := observer.Exec(ctx, `SELECT checksum FROM iori.schema_migrations LIMIT 1`)
	assertReservationSQLState(t, err, "42501")
	_, err = observer.Exec(ctx, `UPDATE iori_api_readiness.schema_migrations SET checksum = checksum`)
	// PostgreSQL rejects an intrinsically read-only view before checking ACLs.
	assertReservationSQLState(t, err, "55000")
	_, err = ordinary.Exec(ctx, `SELECT checksum FROM iori.schema_migrations LIMIT 1`)
	assertReservationSQLState(t, err, "42501")

	for _, tc := range []struct {
		name, change     string
		ordinary, report uint32
	}{
		{"missing view privilege", `REVOKE SELECT ON iori_api_readiness.schema_migrations FROM iori_wal_observer`, 0, 0},
		{"invoker view", `ALTER VIEW iori_api_readiness.schema_migrations SET (security_invoker = true)`, 0, 0},
		{"updatable view", `CREATE OR REPLACE VIEW iori_api_readiness.schema_migrations AS SELECT version, checksum FROM iori.schema_migrations`, 0, 0},
		{"filtered view", `CREATE OR REPLACE VIEW iori_api_readiness.schema_migrations AS SELECT version, checksum FROM iori.schema_migrations WHERE false OFFSET 0`, 0, 0},
		{"extra view column", `CREATE OR REPLACE VIEW iori_api_readiness.schema_migrations AS SELECT version, checksum, 1 AS extra FROM iori.schema_migrations OFFSET 0`, 0, 0},
		{"missing migration", `DELETE FROM iori.schema_migrations WHERE version = 20261128010000`, 0, 0},
		{"changed checksum", `UPDATE iori.schema_migrations SET checksum = decode(repeat('00', 32), 'hex') WHERE version = 20261128010000`, 0, 0},
		{"unexpected version", `UPDATE iori.schema_migrations SET version = version + 1 WHERE version = 20261128010000`, 0, 0},
		{"newer migration", `INSERT INTO iori.schema_migrations SELECT max(version) + 1, decode(repeat('00', 32), 'hex') FROM iori.schema_migrations`, ordinaryOID, reportOID},
		{"ledger RLS", `ALTER TABLE iori.schema_migrations ENABLE ROW LEVEL SECURITY; ALTER TABLE iori.schema_migrations FORCE ROW LEVEL SECURITY`, 0, 0},
		{"login RLS bypass", `ALTER ROLE iori_readiness_test_api BYPASSRLS`, 0, reportOID},
		{"assumable RLS bypass", `GRANT iori_readiness_test_bypass TO iori_readiness_test_report WITH INHERIT FALSE, SET TRUE`, ordinaryOID, 0},
		{"owner membership", `GRANT iori_owner TO iori_readiness_test_api WITH INHERIT FALSE, SET FALSE`, 0, reportOID},
		{"runtime usage revoked", `GRANT iori_runtime TO iori_readiness_test_api WITH INHERIT FALSE, SET TRUE`, 0, reportOID},
		{"ordinary verifier membership", `GRANT iori_barrier_verifier TO iori_readiness_test_api WITH INHERIT FALSE, SET FALSE`, 0, reportOID},
		{"report verifier usage revoked", `GRANT iori_barrier_verifier TO iori_readiness_test_report WITH INHERIT FALSE, SET TRUE`, ordinaryOID, 0},
		{"verifier has another role", `GRANT iori_readiness_test_bypass TO iori_barrier_verifier WITH INHERIT FALSE, SET FALSE`, ordinaryOID, 0},
		{"report function ACL", `REVOKE EXECUTE ON FUNCTION iori.is_barrier_verifier() FROM iori_runtime`, ordinaryOID, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := admin.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			if _, err := tx.Exec(t.Context(), tc.change); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(t.Context(), `SET LOCAL ROLE iori_wal_observer; SET LOCAL statement_timeout = '50ms'`); err != nil {
				t.Fatal(err)
			}
			for _, probe := range []struct {
				login  string
				report bool
				want   uint32
			}{{ordinaryLogin, false, tc.ordinary}, {reportLogin, true, tc.report}} {
				// Keep the two probes independent if the first hits a SQL permission error.
				trial, err := tx.Begin(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				assertObserved(t, trial, database, probe.login, probe.report, probe.want)
				if err := trial.Rollback(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	assertObserved(t, observer, database, ordinaryLogin, false, ordinaryOID)
	assertObserved(t, observer, database, reportLogin, true, reportOID)

	t.Run("rollback and reapply", func(t *testing.T) {
		latest := migrations[len(migrations)-1]
		tx, err := migrator.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
		if err := latest.run(t.Context(), tx, true); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), `DELETE FROM iori.schema_migrations WHERE version = $1`, latest.version); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertObserved(t, observer, database, ordinaryLogin, false, 0)
		var absent bool
		if err := admin.QueryRow(t.Context(), `SELECT pg_catalog.to_regnamespace('iori_api_readiness') IS NULL`).Scan(&absent); err != nil || !absent {
			t.Fatalf("readiness schema survived rollback: %v", err)
		}
		var version int64
		if err := ordinary.QueryRow(t.Context(), `SELECT max(version) FROM iori.schema_migrations`).Scan(&version); err != nil || version >= latest.version {
			t.Fatalf("rollback did not restore the previous runtime ledger access: version=%d err=%v", version, err)
		}
		if err := Migrate(t.Context(), migrator); err != nil {
			t.Fatalf("reapply the readiness migration: %v", err)
		}
		assertObserved(t, observer, database, ordinaryLogin, false, ordinaryOID)
		assertObserved(t, observer, database, reportLogin, true, reportOID)
	})
}

func runtimeReadinessFixturePool(t *testing.T, socket, user, db string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.Host, config.ConnConfig.User, config.ConnConfig.Database = socket, user, db
	config.ConnConfig.Password = ""
	config.ConnConfig.Fallbacks = nil
	if user == "iori_wal_observer" {
		config.ConnConfig.RuntimeParams["statement_timeout"] = "50ms"
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}
