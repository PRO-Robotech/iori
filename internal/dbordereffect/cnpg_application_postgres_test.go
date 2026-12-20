// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestCNPGPostgresInstalledApplicationACLAndMigration(t *testing.T) {
	dsn := os.Getenv("IORI_CNPG_ACCESS_TEST_DSN")
	if dsn == "" {
		t.Skip("set IORI_CNPG_ACCESS_TEST_DSN to the scratch PostgreSQL socket")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.HasPrefix(cfg.Host, "/tmp/iori-cnpg-access.") || cfg.Database != "postgres" {
		t.Fatal("invalid scratch PostgreSQL configuration")
	}
	admin, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(t.Context())
	exec := func(conn *pgx.Conn, statement string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	exec(admin, "CREATE ROLE app_migration LOGIN")
	exec(admin, "CREATE ROLE iori_example_app LOGIN")
	exec(admin, "CREATE DATABASE application OWNER app_migration")
	connect := func(user string) *pgx.Conn {
		t.Helper()
		scoped := cfg.Copy()
		scoped.User, scoped.Database = user, cnpgApplicationDB
		connection, err := pgx.ConnectConfig(t.Context(), scoped)
		if err != nil {
			t.Fatal(err)
		}
		return connection
	}
	owner := connect(cnpgMigrationUser)
	defer owner.Close(t.Context())
	exec(owner, "REVOKE CONNECT, TEMPORARY ON DATABASE application FROM PUBLIC")
	exec(owner, "GRANT CONNECT ON DATABASE application TO iori_example_app")
	exec(owner, "CREATE SCHEMA iori_example AUTHORIZATION app_migration")
	exec(owner, "GRANT USAGE ON SCHEMA iori_example TO iori_example_app")

	app := connect(cnpgRuntimeUser)
	defer app.Close(t.Context())
	verify := func(allowed bool) {
		t.Helper()
		var identity CNPGMaterialSQLIdentity
		err := readCNPGPostgresIdentity(t.Context(), app, cnpgApplicationDB, cnpgRuntimeUser, cnpgMigrationUser, &identity)
		if (err == nil) != allowed {
			t.Fatalf("application privilege result %v, expected ready=%t", err, allowed)
		}
	}
	verify(true)
	exec(owner, "GRANT CREATE ON SCHEMA iori_example TO iori_example_app")
	verify(false)
	exec(owner, "REVOKE CREATE ON SCHEMA iori_example FROM iori_example_app")
	exec(owner, "GRANT TEMPORARY ON DATABASE application TO iori_example_app")
	verify(false)
	exec(owner, "REVOKE TEMPORARY ON DATABASE application FROM iori_example_app")
	exec(admin, "GRANT pg_read_all_data TO iori_example_app")
	verify(false)
	exec(admin, "REVOKE pg_read_all_data FROM iori_example_app")
	exec(owner, "REVOKE USAGE ON SCHEMA iori_example FROM iori_example_app")
	verify(false)
	exec(owner, "GRANT USAGE ON SCHEMA iori_example TO iori_example_app")
	verify(true)
	exec(app, "SET default_transaction_read_only = on")
	verify(false)
	exec(app, "SET default_transaction_read_only = off")
	verify(true)

	migration, err := os.ReadFile("../../examples/config-secret-postgres/migrations/001_notes.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(owner, string(migration))
	exec(app, "INSERT INTO iori_example.notes (id, body) VALUES ('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'runtime write')")
	const lookup = "SELECT body FROM iori_example.notes WHERE id = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'"
	read := func(conn *pgx.Conn) {
		t.Helper()
		var body string
		if err := conn.QueryRow(t.Context(), lookup).Scan(&body); err != nil || body != "runtime write" {
			t.Fatalf("application readback failed: %v", err)
		}
	}
	read(app)
	if err := app.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted := connect(cnpgRuntimeUser)
	defer restarted.Close(t.Context())
	read(restarted)
	for _, statement := range []string{
		"CREATE TABLE iori_example.forbidden (id integer)",
		"UPDATE iori_example.notes SET body = 'forbidden'",
		"DELETE FROM iori_example.notes",
	} {
		var denied *pgconn.PgError
		if _, err := restarted.Exec(t.Context(), statement); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("runtime role acquired an ungranted privilege")
		}
	}
}
