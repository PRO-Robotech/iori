// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationPostgresContract(t *testing.T) {
	dsn := os.Getenv("IORI_CNPG_MIGRATION_TEST_DSN")
	if dsn == "" {
		t.Skip("set IORI_CNPG_MIGRATION_TEST_DSN to the scratch PostgreSQL socket")
	}
	base, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.HasPrefix(base.Host, "/tmp/iori-cnpg-migration.") || base.Database != "postgres" || base.User != "postgres" {
		t.Fatal("invalid scratch PostgreSQL configuration")
	}
	const password = "synthetic-migration-test-password"
	connect := func(user, database string) (*pgx.Conn, error) {
		cfg := base.Copy()
		cfg.User, cfg.Database = user, database
		if user != "postgres" {
			cfg.Password, cfg.RequireAuth = password, "scram-sha-256"
		}
		return pgx.ConnectConfig(t.Context(), cfg)
	}
	mustConnect := func(user, database string) *pgx.Conn {
		t.Helper()
		conn, err := connect(user, database)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	exec := func(conn *pgx.Conn, statement string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	denied := func(conn *pgx.Conn, statement string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if _, err := conn.Exec(t.Context(), statement); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("unexpected privilege for %q: %v", statement, err)
		}
	}

	f := newCNPGMigrationFixture(t)
	plan, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval))
	if err != nil {
		t.Fatal(err)
	}
	login := pgx.Identifier{plan.Login()}.Sanitize()
	validUntil := plan.Approval().ExpiresAt.Format(time.RFC3339)
	admin := mustConnect("postgres", "postgres")
	defer admin.Close(t.Context())
	for _, statement := range []string{
		"CREATE DATABASE application OWNER postgres",
		"CREATE DATABASE bootstrap OWNER postgres",
		"REVOKE CONNECT ON DATABASE postgres, template1, bootstrap, application FROM PUBLIC",
		"REVOKE TEMPORARY ON DATABASE application FROM PUBLIC",
		"CREATE ROLE app_migration NOLOGIN NOINHERIT",
		"CREATE ROLE iori_schema_migrator NOLOGIN NOINHERIT",
		"CREATE ROLE iori_example_app LOGIN PASSWORD '" + password + "'",
		"CREATE ROLE " + login + " LOGIN NOINHERIT PASSWORD '" + password + "' VALID UNTIL '" + validUntil + "'",
		"GRANT CONNECT ON DATABASE application TO iori_example_app, " + login,
		"GRANT iori_schema_migrator TO " + login + " WITH ADMIN FALSE, INHERIT FALSE, SET TRUE",
	} {
		exec(admin, statement)
	}
	setup := mustConnect("postgres", "application")
	defer setup.Close(t.Context())
	exec(setup, "CREATE SCHEMA iori_example AUTHORIZATION app_migration")
	exec(setup, "GRANT CREATE, USAGE ON SCHEMA iori_example TO iori_schema_migrator")
	exec(setup, "GRANT USAGE ON SCHEMA iori_example TO iori_example_app")
	migration := mustConnect(plan.Login(), cnpgApplicationDB)
	defer migration.Close(t.Context())
	verify := func() CNPGMigrationSQLIdentity {
		t.Helper()
		got, err := plan.readSQLContract(t.Context(), migration)
		if err != nil || got.LoginOID == 0 || got.MigrationRoleOID == 0 || got.SchemaOwnerOID == 0 ||
			got.LoginOID == got.MigrationRoleOID || got.SchemaOwnerOID == got.MigrationRoleOID ||
			got.SchemaOID == 0 || got.DatabaseOID == 0 || !got.ValidUntil.Equal(plan.Approval().ExpiresAt) {
			t.Fatalf("exact SQL contract did not verify: %+v %v", got, err)
		}
		return got
	}
	identity := verify()
	for _, test := range []struct {
		name   string
		mutate string
		reset  string
	}{
		{"inherited schema privileges", "GRANT iori_schema_migrator TO " + login + " WITH INHERIT TRUE", "GRANT iori_schema_migrator TO " + login + " WITH INHERIT FALSE"},
		{"disabled SET", "GRANT iori_schema_migrator TO " + login + " WITH SET FALSE", "GRANT iori_schema_migrator TO " + login + " WITH SET TRUE"},
		{"admin membership", "GRANT iori_schema_migrator TO " + login + " WITH ADMIN TRUE", "GRANT iori_schema_migrator TO " + login + " WITH ADMIN FALSE"},
		{"other membership", "GRANT pg_read_all_data TO " + login, "REVOKE pg_read_all_data FROM " + login},
		{"different expiry", "ALTER ROLE " + login + " VALID UNTIL 'infinity'", "ALTER ROLE " + login + " VALID UNTIL '" + validUntil + "'"},
		{"another role can assume the login", "GRANT " + login + " TO iori_example_app", "REVOKE " + login + " FROM iori_example_app"},
		{"another database", "GRANT CONNECT ON DATABASE bootstrap TO " + login, "REVOKE CONNECT ON DATABASE bootstrap FROM " + login},
		{"runtime CREATE", "GRANT CREATE ON SCHEMA iori_example TO iori_example_app", "REVOKE CREATE ON SCHEMA iori_example FROM iori_example_app"},
		{"runtime TEMPORARY", "GRANT TEMPORARY ON DATABASE application TO iori_example_app", "REVOKE TEMPORARY ON DATABASE application FROM iori_example_app"},
		{"migration CREATE grant option", "GRANT CREATE ON SCHEMA iori_example TO iori_schema_migrator WITH GRANT OPTION", "REVOKE GRANT OPTION FOR CREATE ON SCHEMA iori_example FROM iori_schema_migrator"},
		{"migration role owns the schema", "ALTER SCHEMA iori_example OWNER TO iori_schema_migrator",
			"ALTER SCHEMA iori_example OWNER TO app_migration; GRANT CREATE, USAGE ON SCHEMA iori_example TO iori_schema_migrator"},
	} {
		t.Run(test.name, func(t *testing.T) {
			exec(setup, test.mutate)
			defer exec(setup, test.reset)
			if _, err := plan.readSQLContract(t.Context(), migration); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("incorrect SQL state returned %v", err)
			}
		})
	}
	verify()

	denied(migration, "CREATE TABLE iori_example.before_role (id integer)")
	denied(migration, "SET ROLE app_migration")
	denied(migration, "SET ROLE postgres")
	exec(migration, "SET ROLE iori_schema_migrator")
	denied(migration, "CREATE SCHEMA foreign_schema")
	denied(migration, "ALTER SCHEMA iori_example RENAME TO foreign_schema")
	exec(migration, "CREATE TABLE iori_example.records (id integer PRIMARY KEY)")
	exec(migration, "GRANT SELECT, INSERT ON iori_example.records TO iori_example_app")
	exec(migration, "CREATE FUNCTION iori_example.fixture_definer() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
	exec(migration, "RESET ROLE")
	if _, err := plan.readSQLContract(t.Context(), migration); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("persistent definer routine survived SQL readback: %v", err)
	}
	exec(setup, "DROP FUNCTION iori_example.fixture_definer()")
	verify()

	app := mustConnect(cnpgRuntimeUser, cnpgApplicationDB)
	defer app.Close(t.Context())
	exec(app, "INSERT INTO iori_example.records VALUES (1)")
	exec(app, "SELECT id FROM iori_example.records")
	denied(app, "CREATE TABLE iori_example.illegal (id integer)")
	denied(app, "UPDATE iori_example.records SET id = 2")
	denied(app, "DELETE FROM iori_example.records")

	// An expired password rejects a new connection. Drain the existing session
	// by its authenticated login OID even while it is using the migration role.
	exec(migration, "SET ROLE iori_schema_migrator")
	exec(setup, "ALTER ROLE "+login+" VALID UNTIL '2000-01-01T00:00:00Z'")
	conn, err := connect(plan.Login(), cnpgApplicationDB)
	if err == nil {
		conn.Close(t.Context())
		t.Fatal("expired migration role connected")
	}
	var detail *pgconn.PgError
	if !errors.As(err, &detail) || detail.Code != "28P01" {
		t.Fatalf("unexpected expired credential failure: %v", err)
	}
	exec(migration, "SELECT id FROM iori_example.records")
	var drained bool
	err = setup.QueryRow(t.Context(), "SELECT pg_catalog.pg_terminate_backend(pid, 5000) FROM pg_catalog.pg_stat_activity WHERE usesysid = $1",
		identity.LoginOID).Scan(&drained)
	if err != nil || !drained {
		t.Fatalf("drain of migration login %d failed: %v", identity.LoginOID, err)
	}
	if _, err := migration.Exec(t.Context(), "SELECT 1"); err == nil {
		t.Fatal("session survived the exact login OID drain")
	}
	exec(app, "SELECT id FROM iori_example.records")
}
