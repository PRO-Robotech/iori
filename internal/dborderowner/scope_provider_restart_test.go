// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestDatabaseOrderScopeProviderRestartPostgres(t *testing.T) {
	bin := os.Getenv("IORI_SCOPE_PROVIDER_RESTART_BINDIR")
	if bin == "" {
		t.Skip("requires PostgreSQL 18 executables (IORI_SCOPE_PROVIDER_RESTART_BINDIR)")
	}
	ctx := t.Context()
	// A private UNIX socket and freshly initialized data directory tie all
	// pg_ctl actions to the postmaster created by this test.
	scratch, err := os.MkdirTemp("/tmp", "iori-scope-pg-")
	providerTestError(t, err, nil)
	t.Cleanup(func() { _ = os.RemoveAll(scratch) })
	data := filepath.Join(scratch, "data")
	log := filepath.Join(scratch, "postgres.log")
	const admin = "iori_dl01_admin"
	const installer = "iori_scope_fixture_installer"
	run := func(binary string, args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, filepath.Join(bin, binary), args...)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", binary, err, output)
		}
	}
	run("initdb", "-D", data, "-U", admin, "--locale=C", "--encoding=UTF8", "--auth-local=trust", "--auth-host=reject", "--no-instructions")
	pgOptions := "-p 5432 -c listen_addresses= -c unix_socket_directories=" + scratch + " -c unix_socket_permissions=0700 -c cluster_name=iori-dl01"
	run("pg_ctl", "-D", data, "-l", log, "-w", "-t", "15", "-o", pgOptions, "start")
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		stop := exec.CommandContext(stopCtx, filepath.Join(bin, "pg_ctl"), "-D", data, "-w", "-t", "15", "-m", "fast", "stop")
		if output, err := stop.CombinedOutput(); err != nil {
			t.Errorf("stop isolated PostgreSQL: %v\n%s", err, output)
		}
	})

	f := &enrollmentFixture{t: t, socket: scratch, port: "5432", database: "postgres"}
	f.dba = f.connect(admin, f.database)
	clusterIdentity := func() (string, time.Time) {
		t.Helper()
		var systemID string
		var startTime time.Time
		err := f.dba.QueryRow(ctx, `SELECT (pg_catalog.pg_control_system()).system_identifier::text, pg_catalog.pg_postmaster_start_time()
			WHERE pg_catalog.current_setting('data_directory') = $1 AND pg_catalog.inet_server_addr() IS NULL
				AND pg_catalog.current_setting('server_version_num')::integer BETWEEN 180000 AND 189999`, data).Scan(&systemID, &startTime)
		providerTestError(t, err, nil)
		return systemID, startTime
	}
	systemID, before := clusterIdentity()
	f.exec(f.dba, `CREATE ROLE iori_scope_fixture_installer LOGIN NOINHERIT;
		CREATE ROLE iori_db_order_scope_registrar LOGIN NOINHERIT;
		CREATE ROLE iori_db_order_runtime NOLOGIN NOINHERIT;
		CREATE ROLE iori_db_order_effect_runtime NOLOGIN NOINHERIT;
		CREATE ROLE iori_db_order_metadata NOLOGIN NOINHERIT;
		REVOKE ALL ON DATABASE postgres FROM PUBLIC;
		GRANT CONNECT ON DATABASE postgres TO iori_scope_fixture_installer, iori_db_order_scope_registrar,
			iori_db_order_runtime, iori_db_order_metadata;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_scope_fixture_installer WITH GRANT OPTION;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_runtime, iori_db_order_metadata;
		CREATE SCHEMA iori_db_order AUTHORIZATION iori_scope_fixture_installer`)
	sqlInstaller := f.connect(installer, f.database)
	for _, sql := range []string{schemaSQL, effectsSQL, scopeEnrollmentGrantsSQL} {
		f.exec(sqlInstaller, sql)
	}
	scope := enrollmentTestScope(55)
	installScopeProviderFixture(f, scope.InstallationID)
	seedProviderEnvironment(f, scope, true, true, true)
	verify := ScopeEnrollmentVerifiers{
		ConfirmEnvironment: func(context.Context, Scope) (time.Time, error) { return time.Now().Add(time.Minute), nil },
		Enroll: func(context.Context, ScopeEnrollment, []byte) (ProofVerification, error) {
			return fixtureProofVerification(true)
		},
		Retire: func(context.Context, ScopeEnrollment, []byte) (ProofVerification, error) {
			return fixtureProofVerification(false)
		},
	}
	wal := new(fixtureWAL)
	registrar, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), scope.InstallationID, wal, verify)
	providerTestError(t, err, nil)
	defer registrar.Close()
	pair, err := registrar.Allocate(ctx, scope)
	providerTestError(t, err, nil)
	var allocated string
	err = f.dba.QueryRow(ctx, `SELECT openbao_enrollment_generation::text FROM iori_db_order.scope_provider_pairs`).Scan(&allocated)
	if err != nil || !jwsv1.ValidJTI(allocated) {
		t.Fatalf("missing generation before PostgreSQL restart: %v", err)
	}
	registrar.Close()

	run("pg_ctl", "-D", data, "-l", log, "-w", "-t", "15", "-m", "fast", "-o", pgOptions, "restart")
	f.dba = f.connect(admin, f.database)
	restartedID, after := clusterIdentity()
	if restartedID != systemID || !after.After(before) {
		t.Fatalf("expected restarted PostgreSQL system %s at a new start time after %v, got %s at %v", systemID, before, restartedID, after)
	}
	restarted, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), scope.InstallationID, wal, verify)
	providerTestError(t, err, nil)
	defer restarted.Close()
	providerTestConcurrentAllocation(t, restarted, scope, pair)
	proof := []byte("verified fixture enrollment")
	providerTestError(t, restarted.Enroll(ctx, pair, proof), nil)
	approval, err := restarted.ConfirmEnrolled(ctx, pair, proof)
	providerTestError(t, err, nil)
	persisted, err := restarted.ConfirmOpenBaoEnrollmentGeneration(ctx, pair, proof, approval)
	if err != nil || persisted != allocated {
		t.Fatalf("OpenBao enrollment generation changed after PostgreSQL restart: %v", err)
	}
	reader := f.connect(pair.Reader.Name, f.database)
	assertEnrollmentScope(t, reader, scope, true)
}
