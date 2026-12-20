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

func TestCNPGMigrationBootstrapIssuesAndRetiresExactLease(t *testing.T) {
	dsn := os.Getenv("IORI_CNPG_MIGRATION_BROKER_TEST_DSN")
	if dsn == "" {
		t.Skip("set IORI_CNPG_MIGRATION_BROKER_TEST_DSN to the scratch broker PostgreSQL socket")
	}
	base, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.HasPrefix(base.Host, "/tmp/iori-cnpg-migration.") || base.User != "postgres" || base.Database != "postgres" {
		t.Fatal("invalid scratch broker PostgreSQL configuration")
	}
	connect := func(user, database, password string) (*pgx.Conn, error) {
		cfg := base.Copy()
		cfg.User, cfg.Database, cfg.Password = user, database, password
		if password != "" {
			cfg.RequireAuth = "scram-sha-256"
		}
		return pgx.ConnectConfig(t.Context(), cfg)
	}
	mustConnect := func(user, database, password string) *pgx.Conn {
		t.Helper()
		conn, err := connect(user, database, password)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(t.Context()) })
		return conn
	}
	exec := func(conn *pgx.Conn, statement string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	deny := func(err error) {
		t.Helper()
		var detail *pgconn.PgError
		if !errors.As(err, &detail) || detail.Code != "42501" {
			t.Fatalf("unexpected authorization result: %v", err)
		}
	}
	admin := mustConnect("postgres", "postgres", "")
	exec(admin, "CREATE ROLE bootstrap_owner LOGIN")
	exec(admin, "CREATE DATABASE application OWNER bootstrap_owner")
	exec(admin, "REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC")
	application := mustConnect("postgres", cnpgApplicationDB, "")
	exec(application, CNPGMigrationBootstrapSQL())
	const runtimePassword = "fixture-only-runtime-password"
	exec(application, "CREATE ROLE iori_example_app LOGIN PASSWORD '"+runtimePassword+"'")
	exec(application, "GRANT CONNECT ON DATABASE application TO iori_example_app")
	exec(application, "GRANT USAGE ON SCHEMA iori_example TO iori_example_app")
	machine := mustConnect(CNPGMigrationBrokerRole, cnpgApplicationDB, "")
	runtime := mustConnect(cnpgRuntimeUser, cnpgApplicationDB, runtimePassword)
	_, err = machine.Exec(t.Context(), "CREATE ROLE arbitrary_role LOGIN")
	deny(err)
	_, err = machine.Exec(t.Context(), "SELECT * FROM iori_migration.leases")
	deny(err)

	f := newCNPGMigrationFixture(t)
	plan, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval))
	if err != nil {
		t.Fatal(err)
	}
	jobUID, podUID := uid(81), uid(82)
	password := strings.Repeat("A", 43)
	issue := func(conn *pgx.Conn, requested CNPGMigrationPlan, pod, secret string) (uint32, error) {
		var roleOID uint32
		err := conn.QueryRow(t.Context(), "SELECT iori_migration.issue($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid,$6,$7)",
			requested.Approval().DecisionID, requested.Login(), requested.Digest(), jobUID, pod,
			requested.Approval().ExpiresAt, secret).Scan(&roleOID)
		return roleOID, err
	}
	_, err = issue(runtime, plan, podUID, password)
	deny(err)
	role, err := issue(machine, plan, podUID, password)
	if err != nil || role == 0 {
		t.Fatalf("issue failed: %v", err)
	}
	if retry, err := issue(machine, plan, podUID, password); retry != role || err != nil {
		t.Fatalf("retry did not return the exact role: %d, %v", retry, err)
	}
	_, err = issue(machine, plan, uid(83), password)
	deny(err)
	_, err = issue(machine, plan, podUID, strings.Repeat("B", 43))
	deny(err)

	second := newCNPGMigrationFixture(t)
	second.approval.DecisionID = uid(84)
	second.approval.Target.Job.Key.RunKey = "migration.2"
	second.current.Target = second.approval.Target
	next, err := second.verifier.Verify(t.Context(), second.approval, second.sign(t, second.approval))
	if err != nil {
		t.Fatal(err)
	}
	_, err = issue(machine, next, podUID, password)
	deny(err)

	migration := mustConnect(plan.Login(), cnpgApplicationDB, password)
	if identity, err := plan.readSQLContract(t.Context(), migration); err != nil || identity.LoginOID != role {
		t.Fatalf("broker issued a role outside its SQL contract: %v", err)
	}
	exec(migration, "SET ROLE iori_schema_migrator")
	exec(migration, "CREATE TABLE iori_example.fixture (id integer)")
	_, err = migration.Exec(t.Context(), "CREATE FUNCTION iori_example.bad() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
	deny(err)

	args := []any{plan.Approval().DecisionID, plan.Login(), plan.Digest(), jobUID, podUID}
	var drained bool
	err = machine.QueryRow(t.Context(), "SELECT iori_migration.drain($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid)", args...).Scan(&drained)
	deny(err)
	for range 2 {
		var disabled uint32
		err = machine.QueryRow(t.Context(), "SELECT iori_migration.disable($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid)", args...).Scan(&disabled)
		if err != nil || disabled != role {
			t.Fatalf("disable did not select the login OID: %d, %v", disabled, err)
		}
	}
	conn, err := connect(plan.Login(), cnpgApplicationDB, password)
	if err == nil {
		conn.Close(t.Context())
		t.Fatal("disabled login authenticated again")
	}
	for range 2 {
		err = machine.QueryRow(t.Context(), "SELECT iori_migration.drain($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid)", args...).Scan(&drained)
		if err != nil || !drained {
			t.Fatalf("exact lease drain failed: %t, %v", drained, err)
		}
	}
	if _, err := migration.Exec(t.Context(), "SELECT 1"); err == nil {
		t.Fatal("migration session survived retirement")
	}
	_, err = issue(machine, plan, podUID, password)
	deny(err)
	if _, err := issue(machine, next, podUID, password); err != nil {
		t.Fatalf("serialized next lease did not start after verified drain: %v", err)
	}

	cancelled := newCNPGMigrationFixture(t)
	cancelled.approval.DecisionID = uid(85)
	cancelled.approval.Target.Job.Key.RunKey = "migration.3"
	cancelled.current.Target = cancelled.approval.Target
	pending, err := cancelled.verifier.Verify(t.Context(), cancelled.approval, cancelled.sign(t, cancelled.approval))
	if err != nil {
		t.Fatal(err)
	}
	args = []any{pending.Approval().DecisionID, pending.Login(), pending.Digest(), jobUID, podUID}
	for range 2 {
		var disabled uint32
		err := machine.QueryRow(t.Context(), "SELECT iori_migration.disable($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid)", args...).Scan(&disabled)
		if err != nil || disabled != 0 {
			t.Fatalf("cancellation before SQL creation did not retain a tombstone: %d, %v", disabled, err)
		}
	}
	_, err = issue(machine, pending, podUID, password)
	deny(err)
}
