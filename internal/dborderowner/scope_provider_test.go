// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/store"
)

//go:embed scope_provider.sql
var scopeProviderSQL string

//go:embed scope_provider_openbao_generation.sql
var scopeProviderOpenBaoGenerationSQL string

func TestScopeProviderLoginNames(t *testing.T) {
	scope := enrollmentTestScope(1)
	writer, reader, err := ScopeProviderLoginNames(scope, 1)
	if err != nil || writer != "iori_dbo_w_f432ed0b06c390d5bab39ed3d3880a28f4b0eacb3a9ce41b" ||
		reader != "iori_dbo_r_f432ed0b06c390d5bab39ed3d3880a28f4b0eacb3a9ce41b" {
		t.Fatalf("derived names %q, %q: %v", writer, reader, err)
	}
	if _, _, err := ScopeProviderLoginNames(scope, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero generation: %v", err)
	}
}

type providerTestWAL struct {
	fixtureWAL
	noApproval atomic.Bool
}

func (w *providerTestWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if w.noApproval.Load() {
		return store.WALApproval{}, ErrUnavailable
	}
	return w.fixtureWAL.Open(ctx, primary)
}

func TestDatabaseOrderScopeProviderPostgres(t *testing.T) {
	ctx := t.Context()
	f := newEnrollmentFixture(t)
	firstScope, neighbor := enrollmentTestScope(21), enrollmentTestScope(22)
	unconfirmed := enrollmentTestScope(23)
	cancelScope := enrollmentTestScope(24)
	collisionScope := enrollmentTestScope(25)

	installScopeProviderFixture(f, firstScope.InstallationID)
	defer func() {
		// PostgreSQL tracks the provider as the grantor for its dynamic LOGINs.
		f.logins = append(f.logins, "iori_db_order_scope_provider")
	}()

	var drained bool
	var allowEnvironment = true
	verifiers := ScopeEnrollmentVerifiers{
		ConfirmEnvironment: func(_ context.Context, scope Scope) (time.Time, error) {
			if allowEnvironment && (scope == firstScope || scope == neighbor || scope == cancelScope || scope == collisionScope) {
				return time.Now().Add(15 * time.Second), nil
			}
			return time.Time{}, nil
		},
		Enroll: func(_ context.Context, enrollment ScopeEnrollment, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(evidence, fixtureProof("enroll", enrollment)))
		},
		Retire: func(_ context.Context, enrollment ScopeEnrollment, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(drained && bytes.Equal(evidence, fixtureProof("retire", enrollment)))
		},
	}
	wal := new(providerTestWAL)
	openRegistrar := func() *ScopeRegistrar {
		t.Helper()
		r, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), firstScope.InstallationID, wal, verifiers)
		providerTestError(t, err, nil)
		t.Cleanup(r.Close)
		return r
	}
	registrar := openRegistrar()
	limited := f.connect(scopeRegistrarLogin, f.database)
	const allocate = `SELECT outcome FROM iori_db_order.allocate_scope_provider_pair($1,$2,$3,$4,$5)`
	const enroll = `SELECT iori_db_order.change_scope_enrollment(false,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`
	const retire = `SELECT iori_db_order.change_scope_enrollment(true,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`
	const fence = `SELECT iori_db_order.fence_scope_provider_pair($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	const confirm = `SELECT iori_db_order.confirm_scope_provider_pair($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	assertOutcome := func(t *testing.T, query, expected string, args ...any) {
		t.Helper()
		var actual string
		if err := limited.QueryRow(ctx, query, args...).Scan(&actual); err != nil || actual != expected {
			t.Fatalf("SQL provider call returned %q, expected %q: %v", actual, expected, err)
		}
	}
	seedProviderEnvironment(f, firstScope, true, true, true)
	seedProviderEnvironment(f, neighbor, true, true, true)
	seedProviderEnvironment(f, unconfirmed, false, true, true)
	seedProviderEnvironment(f, cancelScope, true, true, true)
	seedProviderEnvironment(f, collisionScope, true, true, true)

	t.Run("canonical Environment and narrow SQL ACL", func(t *testing.T) {
		foreign := firstScope
		foreign.Address.AccountID = neighbor.Address.AccountID
		if got, err := registrar.Allocate(ctx, foreign); got != (ScopeEnrollment{}) || !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign account allocated %+v: %v", got, err)
		}
		if _, err := registrar.Allocate(ctx, unconfirmed); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
		assertOutcome(t, allocate, "denied", scopeArgs(foreign)...)
		assertOutcome(t, allocate, "denied", scopeArgs(unconfirmed)...)
		anotherInstallation := firstScope
		anotherInstallation.InstallationID = "other-installation"
		if _, err := limited.Exec(ctx, `SELECT pg_catalog.set_config('iori.database_order_installation_id','other-installation',false)`); err != nil {
			t.Fatal(err)
		}
		assertOutcome(t, allocate, "denied", scopeArgs(anotherInstallation)...)
		allowEnvironment = false
		_, err := registrar.Allocate(ctx, firstScope)
		providerTestError(t, err, ErrDenied)
		allowEnvironment = true

		for _, sql := range []string{
			`SELECT * FROM iori_db_order.runtime_scopes`,
			`SELECT * FROM iori_db_order.scope_provider_pairs`,
			`SELECT * FROM iori_db_order.scope_provider_passwordless`,
			`SELECT * FROM iori_db_order.scope_provider_enrollments`,
			`SELECT * FROM pg_catalog.pg_authid`,
			`SELECT iori_db_order.scope_provider_login_matches(0::oid,'x'::name,'writer',NULL::boolean,false)`,
			`SELECT * FROM iori.locate_environment_registration('forbidden')`,
			`SET ROLE iori_db_order_scope_provider`,
			`SET ROLE iori_db_order_runtime`,
			`CREATE ROLE iori_provider_fixture_unexpected NOLOGIN`,
		} {
			providerTestSQLState(t, limited, "42501", sql)
		}
		providerTestSQLState(t, f.dba, "0A000", `TRUNCATE iori_db_order.scope_provider_pairs`)
		providerTestSQLState(t, f.dba, "23514", `TRUNCATE iori_db_order.scope_provider_pairs, iori_db_order.scope_provider_qualifications`)
		if count := f.rows("scope_provider_pairs"); count != 0 {
			t.Fatalf("denied path created %d pair(s)", count)
		}
	})

	t.Run("approval refusal and advisory lock cancellation", func(t *testing.T) {
		wal.noApproval.Store(true)
		_, err := registrar.Allocate(ctx, cancelScope)
		providerTestError(t, err, ErrUnavailable)
		wal.noApproval.Store(false)
		lock, err := f.dba.Begin(ctx)
		providerTestError(t, err, nil)
		defer func() { _ = lock.Rollback(context.Background()) }()
		_, err = lock.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
			'iori/database-order/scope-enrollment/v1',$1::text,$2::text,$3::text,$4::text,$5::text)::text,0))`, scopeArgs(cancelScope)...)
		providerTestError(t, err, nil)
		short, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		_, err = registrar.Allocate(short, cancelScope)
		providerTestError(t, err, ErrUnavailable)
		providerTestError(t, lock.Rollback(ctx), nil)
		if count := f.rows("scope_provider_pairs"); count != 0 {
			t.Fatalf("unapproved or cancelled path created %d pair(s)", count)
		}
	})

	t.Run("occupied name cannot be adopted and both DDL writes roll back", func(t *testing.T) {
		writer, reader, err := ScopeProviderLoginNames(collisionScope, 1)
		providerTestError(t, err, nil)
		occupied := f.login(reader, "IN ROLE iori_db_order_metadata")
		_, err = registrar.Allocate(ctx, collisionScope)
		providerTestError(t, err, ErrConflict)
		pinned := f.catalogScopeProviderLogin(t, reader)
		if pinned != occupied.OID || f.catalogScopeProviderLogin(t, writer) != 0 || f.rows("scope_provider_pairs") != 0 {
			t.Fatal("conflicting reader was adopted or the transaction left a writer")
		}
	})

	var first ScopeEnrollment
	t.Run("lost WAL acknowledgement and concurrent restart recovery", func(t *testing.T) {
		wal.unavailable.Store(true)
		got, err := registrar.Allocate(ctx, firstScope)
		providerTestError(t, err, ErrUnavailable)
		if got != (ScopeEnrollment{}) || f.rows("scope_provider_pairs") != 1 {
			t.Fatal("an indeterminate COMMIT must retain both roles without returning them")
		}
		writer, reader, err := ScopeProviderLoginNames(firstScope, 1)
		providerTestError(t, err, nil)
		f.logins = append(f.logins, writer, reader)
		pinned := ScopeEnrollment{Scope: firstScope, Generation: 1,
			Writer: ScopeLogin{Name: writer, OID: f.catalogScopeProviderLogin(t, writer)},
			Reader: ScopeLogin{Name: reader, OID: f.catalogScopeProviderLogin(t, reader)}}
		if !pinned.valid() {
			t.Fatalf("indeterminate commit lost a role: %+v", pinned)
		}
		ok, err := registrar.ConfirmAllocated(ctx, pinned)
		providerTestError(t, err, ErrUnavailable)
		if ok {
			t.Fatal("confirmed an allocation without independent WAL")
		}
		registrar.Close()
		wal.unavailable.Store(false)
		registrar = openRegistrar()
		first = pinned
		providerTestConcurrentAllocation(t, registrar, firstScope, pinned)
		found, err := registrar.ConfirmAllocated(ctx, first)
		providerTestError(t, err, nil)
		if !found || f.rows("scope_provider_pairs") != 1 {
			t.Fatal("recovery failed to confirm the original persisted pair")
		}
	})

	var second ScopeEnrollment
	t.Run("first allocation serializes and scope enrollment checks exact ledger", func(t *testing.T) {
		second = providerTestConcurrentAllocation(t, registrar, neighbor, ScopeEnrollment{})
		if second.Writer.OID != 0 && second.Reader.OID != 0 {
			f.logins = append(f.logins, second.Writer.Name, second.Reader.Name)
		}
		if second == first || f.rows("scope_provider_pairs") != 2 {
			t.Fatal("concurrent callers did not receive one immutable new pair")
		}
		wrong := first
		wrong.Scope = neighbor
		assertOutcome(t, enroll, "denied", append(scopeProviderPairArgs(wrong), digest([]byte("fixture")))...)
		assertOutcome(t, fence, "denied", scopeProviderPairArgs(wrong)...)
		mixed := first
		mixed.Reader = second.Reader
		assertOutcome(t, enroll, "denied", append(scopeProviderPairArgs(mixed), digest([]byte("fixture")))...)
		native := f.pair(firstScope, 1, "bypass")
		assertOutcome(t, enroll, "denied", append(scopeProviderPairArgs(native), digest([]byte("fixture")))...)

		writer := f.connect(first.Writer.Name, f.database)
		defer func() { _ = writer.Close(context.Background()) }()
		providerTestSQLState(t, writer, "42501", allocate, scopeArgs(firstScope)...)
		providerTestSQLState(t, writer, "42501", `SET ROLE iori_db_order_runtime`)
		assertEnrollmentScope(t, writer, firstScope, false)
		proof := fixtureProof("enroll", first)
		allowEnvironment = false
		providerTestError(t, registrar.Enroll(ctx, first, proof), ErrDenied)
		allowEnvironment = true
		providerTestError(t, registrar.Enroll(ctx, first, proof), nil)
		providerTestError(t, registrar.Enroll(ctx, second, fixtureProof("enroll", second)), nil)
		assertEnrollmentScope(t, writer, firstScope, true)
		assertEnrollmentScope(t, writer, neighbor, false)
	})

	t.Run("stale physical standby masks rows and provider results", func(t *testing.T) {
		bin := os.Getenv("IORI_SCOPE_PROVIDER_RESTART_BINDIR")
		if bin == "" {
			t.Skip("requires PostgreSQL 18 executables (IORI_SCOPE_PROVIDER_RESTART_BINDIR)")
		}
		owner := f.writer(first, wal)
		defer owner.Close()
		order := acceptEffectOrder(t, owner, firstScope, "standby-registry-order", 211)

		standby := startScopeProviderStandby(t, f, bin)
		standbyReader := standby.connect(first.Reader.Name, f.database)
		standbyWriter := standby.connect(first.Writer.Name, f.database)
		standbyRegistrar := standby.connect(scopeRegistrarLogin, f.database)
		const countOrder = `SELECT count(*) FROM iori_db_order.orders WHERE request_id=$1`
		providerTestOrderCount(t, standby.dba, countOrder, order.Key.RequestID, 1)
		standby.exec(standby.dba, `SELECT pg_catalog.pg_wal_replay_pause()`)
		awaitScopeStandbyReplayPause(t, standby.dba)
		writerName := pgx.Identifier{first.Writer.Name}.Sanitize()
		_, err := f.dba.Exec(t.Context(), `ALTER ROLE `+writerName+` PASSWORD 'isolated standby drift fixture'`)
		providerTestError(t, err, nil)
		t.Cleanup(func() { f.exec(f.dba, `ALTER ROLE `+writerName+` PASSWORD NULL`) })
		assertScopeProviderCredentialState(t, standby.dba, first.Writer, true, true)
		for _, runtime := range []*pgx.Conn{standbyReader, standbyWriter} {
			assertEnrollmentScope(t, runtime, firstScope, false)
			providerTestOrderCount(t, runtime, countOrder, order.Key.RequestID, 0)
		}
		for _, call := range []struct {
			query string
			args  []any
		}{
			{allocate, scopeArgs(firstScope)},
			{fence, scopeProviderPairArgs(first)},
			{enroll, append(scopeProviderPairArgs(first), digest([]byte("fixture")))},
			{retire, append(scopeProviderPairArgs(first), digest([]byte("fixture")))},
		} {
			var outcome string
			err := standbyRegistrar.QueryRow(t.Context(), call.query, call.args...).Scan(&outcome)
			if err != nil || outcome != "denied" {
				t.Fatalf("standby mutation returned %q for %s: %v", outcome, call.query, err)
			}
		}
		var confirmed bool
		err = standbyRegistrar.QueryRow(t.Context(), confirm, scopeProviderPairArgs(first)...).Scan(&confirmed)
		if err != nil || confirmed {
			t.Fatalf("standby confirmed the stale pair: %v (%v)", confirmed, err)
		}
	})

	t.Run("credential and catalog drift fail closed", func(t *testing.T) {
		writer := pgx.Identifier{second.Writer.Name}.Sanitize()
		writerConn := f.connect(second.Writer.Name, f.database)
		readerConn := f.connect(second.Reader.Name, f.database)
		defer func() { _ = writerConn.Close(context.Background()) }()
		defer func() { _ = readerConn.Close(context.Background()) }()
		assertEnrollmentScope(t, writerConn, neighbor, true)
		assertEnrollmentScope(t, readerConn, neighbor, true)
		f.exec(f.dba, `ALTER ROLE `+writer+` PASSWORD 'isolated provider catalog test'`)
		assertEnrollmentScope(t, writerConn, neighbor, false)
		assertEnrollmentScope(t, readerConn, neighbor, false)
		confirmed, err := registrar.ConfirmAllocated(ctx, second)
		providerTestError(t, err, nil)
		if confirmed {
			t.Fatal("catalog password drift confirmed as active")
		}
		_, err = registrar.Allocate(ctx, neighbor)
		providerTestError(t, err, ErrConflict)
		assertOutcome(t, enroll, "denied", append(scopeProviderPairArgs(second), digest([]byte("fixture")))...)
		f.exec(f.dba, `ALTER ROLE `+writer+` PASSWORD NULL`)
		assertEnrollmentScope(t, writerConn, neighbor, true)
		assertEnrollmentScope(t, readerConn, neighbor, true)
		backupName := "iori_provider_fixture_previous"
		backup := pgx.Identifier{backupName}.Sanitize()
		f.exec(f.dba, `ALTER ROLE `+writer+` RENAME TO `+backup)
		defer func() {
			f.exec(f.dba, `DROP ROLE IF EXISTS `+writer)
			f.exec(f.dba, `ALTER ROLE `+backup+` RENAME TO `+writer)
		}()
		f.exec(f.dba, `CREATE ROLE `+writer+` LOGIN PASSWORD 'isolated replacement fixture' IN ROLE iori_db_order_runtime,iori_db_order_effect_runtime`)
		replacement := f.catalogScopeProviderLogin(t, second.Writer.Name)
		if replacement == 0 || replacement == second.Writer.OID {
			t.Fatal("replacement did not change the identity")
		}
		confirmed, err = registrar.ConfirmAllocated(ctx, second)
		providerTestError(t, err, nil)
		if confirmed {
			t.Fatal("replaced catalog role satisfied original ledger")
		}
		_, err = registrar.Allocate(ctx, neighbor)
		providerTestError(t, err, ErrConflict)
		adoption := second
		adoption.Writer.OID = replacement
		assertOutcome(t, enroll, "denied", append(scopeProviderPairArgs(adoption), digest([]byte("fixture")))...)
		assertOutcome(t, retire, "denied", append(scopeProviderPairArgs(second), digest([]byte("fixture")))...)
		assertOutcome(t, fence, "conflict", scopeProviderPairArgs(second)...)
		assertScopeProviderCredentialState(t, f.dba, adoption.Writer, true, false)
		assertScopeProviderCredentialState(t, f.dba, second.Reader, true, true)
	})

	t.Run("authorized retirement fences and rotation issues the next generation", func(t *testing.T) {
		writer := f.connect(first.Writer.Name, f.database)
		defer func() { _ = writer.Close(context.Background()) }()
		proof := fixtureProof("retire", first)
		providerTestError(t, registrar.Retire(ctx, first, proof), ErrDenied)
		assertEnrollmentScope(t, writer, firstScope, true)
		writerName := pgx.Identifier{first.Writer.Name}.Sanitize()
		readerName := pgx.Identifier{first.Reader.Name}.Sanitize()
		f.exec(f.dba, `ALTER ROLE `+writerName+` PASSWORD 'isolated writer drift fixture'`)
		f.exec(f.dba, `ALTER ROLE `+readerName+` NOLOGIN PASSWORD 'isolated reader drift fixture'`)
		assertOutcome(t, retire, "denied", append(scopeProviderPairArgs(first), digest([]byte("fixture")))...)
		drained = true
		f.exec(f.dba, `GRANT iori_db_order_effect_runtime TO `+readerName)
		providerTestError(t, registrar.Retire(ctx, first, proof), ErrConflict)
		assertScopeProviderCredentialState(t, f.dba, first.Writer, true, false)
		assertScopeProviderCredentialState(t, f.dba, first.Reader, false, false)
		f.exec(f.dba, `REVOKE iori_db_order_effect_runtime FROM `+readerName)
		providerTestError(t, registrar.Retire(ctx, first, proof), ErrUnavailable)
		assertScopeProviderCredentialState(t, f.dba, first.Writer, false, true)
		assertScopeProviderCredentialState(t, f.dba, first.Reader, false, true)
		assertOutcome(t, retire, "unavailable", append(scopeProviderPairArgs(first), digest([]byte("fixture")))...)
		assertEnrollmentScope(t, writer, firstScope, false)
		_, err := registrar.Allocate(ctx, firstScope)
		providerTestError(t, err, ErrConflict)
		ok, err := registrar.ConfirmAllocated(ctx, first)
		providerTestError(t, err, nil)
		if ok {
			t.Fatal("fenced pair still confirmed as live")
		}
		providerTestError(t, writer.Close(ctx), nil)
		f.awaitScopeSessionsClosed(t, first)
		providerTestError(t, registrar.Retire(ctx, first, proof), nil)
		providerTestError(t, registrar.Retire(ctx, first, proof), nil)
		next, err := registrar.Allocate(ctx, firstScope)
		providerTestError(t, err, nil)
		f.logins = append(f.logins, next.Writer.Name, next.Reader.Name)
		if next.Generation != first.Generation+1 || next.Writer == first.Writer || next.Reader == first.Reader ||
			f.rows("runtime_scope_retirements") != 2 || f.rows("scope_provider_pairs") != 3 {
			t.Fatalf("rotation returned %+v after %+v", next, first)
		}
		providerTestError(t, registrar.Enroll(ctx, next, fixtureProof("enroll", next)), nil)
	})
}

func startScopeProviderStandby(t *testing.T, primary *enrollmentFixture, bin string) *enrollmentFixture {
	t.Helper()
	scratch, err := os.MkdirTemp("/tmp", "iori-scope-standby-")
	providerTestError(t, err, nil)
	data := filepath.Join(scratch, "data")
	log := filepath.Join(scratch, "postgres.log")
	t.Cleanup(func() {
		if _, err := os.Stat(filepath.Join(data, "postmaster.pid")); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, filepath.Join(bin, "pg_ctl"), "-D", data, "-m", "fast", "-t", "15", "-w", "stop")
			if output, err := command.CombinedOutput(); err != nil {
				t.Errorf("stop private PostgreSQL standby %s: %v\n%s", data, err, output)
				return
			}
		}
		if err := os.RemoveAll(scratch); err != nil {
			t.Error(err)
		}
	})
	run := func(binary string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, binary, args...)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", binary, err, output)
		}
	}
	clientBin := os.Getenv("PG_CLIENT_BINDIR")
	if clientBin == "" {
		clientBin = bin
	}
	run(filepath.Join(clientBin, "pg_basebackup"), "-D", data, "-R", "-X", "stream", "-c", "fast", "-w", "-h", primary.socket, "-p", primary.port, "-U", "iori_dl01_admin")
	options := "-p 5432 -c listen_addresses= -c unix_socket_directories=" + scratch + " -c unix_socket_permissions=0700"
	run(filepath.Join(bin, "pg_ctl"), "-D", data, "-l", log, "-w", "-t", "15", "-o", options, "start")
	standby := &enrollmentFixture{t: t, socket: scratch, port: "5432", database: primary.database}
	standby.dba = standby.connect("iori_dl01_admin", standby.database)
	var inRecovery bool
	err = standby.dba.QueryRow(t.Context(), `SELECT pg_catalog.pg_is_in_recovery()
		AND pg_catalog.inet_server_addr() IS NULL AND pg_catalog.current_setting('data_directory')=$1`, data).Scan(&inRecovery)
	if err != nil || !inRecovery {
		t.Fatalf("did not start the private PostgreSQL standby: %v (%v)", inRecovery, err)
	}
	return standby
}

func awaitScopeStandbyReplayPause(t *testing.T, standby *pgx.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var paused bool
		err := standby.QueryRow(ctx, `SELECT pg_catalog.pg_get_wal_replay_pause_state() = 'paused'`).Scan(&paused)
		providerTestError(t, err, nil)
		if paused {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("private PostgreSQL standby did not pause WAL replay")
		case <-ticker.C:
		}
	}
}

func providerTestOrderCount(t *testing.T, conn *pgx.Conn, query, requestID string, want int) {
	t.Helper()
	var got int
	if err := conn.QueryRow(t.Context(), query, requestID).Scan(&got); err != nil || got != want {
		t.Fatalf("registry row count as %s: got %d, want %d (%v)", conn.Config().User, got, want, err)
	}
}

func assertScopeProviderCredentialState(t *testing.T, dba *pgx.Conn, login ScopeLogin, wantLogin, wantPasswordless bool) {
	t.Helper()
	const query = `SELECT role.rolcanlogin, EXISTS (SELECT FROM iori_db_order.scope_provider_passwordless AS certificate
		WHERE certificate.oid = role.oid AND certificate.rolname = role.rolname)
		FROM pg_catalog.pg_roles AS role WHERE role.oid=$1 AND role.rolname=$2`
	var canLogin, passwordless bool
	err := dba.QueryRow(t.Context(), query, login.OID, login.Name).Scan(&canLogin, &passwordless)
	if err != nil || canLogin != wantLogin || passwordless != wantPasswordless {
		t.Fatalf("role %q LOGIN=%v PASSWORD NULL=%v, expected LOGIN=%v PASSWORD NULL=%v (%v)",
			login.Name, canLogin, passwordless, wantLogin, wantPasswordless, err)
	}
}

func installScopeProviderFixture(f *enrollmentFixture, installation string) {
	installScopeProviderFixtureSQL(f, installation, scopeProviderSQL, scopeProviderOpenBaoGenerationSQL)
}

func installScopeProviderFixtureSQL(f *enrollmentFixture, installation string, scripts ...string) {
	f.t.Helper()
	ctx := f.t.Context()

	tx, err := f.dba.Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('iori.database_order_installation_id',$1,true)`, installation); err != nil {
		f.t.Fatal(err)
	}
	for _, script := range scripts {
		if _, err := tx.Exec(ctx, script, pgx.QueryExecModeSimpleProtocol); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		f.t.Fatal(err)
	}
	installProviderEnvironmentFixture(f)
}

func installProviderEnvironmentFixture(f *enrollmentFixture) {
	f.t.Helper()
	f.exec(f.dba, `CREATE SCHEMA iori;
		CREATE TABLE iori.test_scope_environments (
			account_id text, project_id text, application_id text, environment_id text PRIMARY KEY,
			confirmed boolean, parent_confirmed boolean, native_source_version timestamptz
		);
		CREATE FUNCTION iori.locate_environment_registration(text)
		RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text, confirmed boolean,
			parent_confirmed boolean, native_source_version timestamptz)
		LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog AS $sql$
			SELECT * FROM iori.test_scope_environments AS e WHERE e.environment_id=$1
		$sql$;
		REVOKE ALL ON SCHEMA iori FROM PUBLIC;
		REVOKE ALL ON FUNCTION iori.locate_environment_registration(text) FROM PUBLIC;
		GRANT USAGE ON SCHEMA iori TO iori_db_order_scope_provider;
		GRANT EXECUTE ON FUNCTION iori.locate_environment_registration(text) TO iori_db_order_scope_provider`)
}

func seedProviderEnvironment(f *enrollmentFixture, scope Scope, confirmed, parentConfirmed, native bool) {
	f.t.Helper()
	args := append(scopeArgs(scope)[1:], confirmed, parentConfirmed, native)
	_, err := f.dba.Exec(f.t.Context(), `INSERT INTO iori.test_scope_environments
		VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $7::boolean THEN pg_catalog.clock_timestamp() END)`, args...)
	providerTestError(f.t, err, nil)
}

func (f *enrollmentFixture) catalogScopeProviderLogin(t *testing.T, name string) uint32 {
	t.Helper()
	var oid uint32
	err := f.dba.QueryRow(t.Context(), `SELECT coalesce((SELECT role.oid FROM pg_catalog.pg_roles AS role WHERE role.rolname=$1),0)`, name).Scan(&oid)
	providerTestError(t, err, nil)
	return oid
}

func providerTestConcurrentAllocation(t *testing.T, registrar *ScopeRegistrar, scope Scope, expected ScopeEnrollment) ScopeEnrollment {
	t.Helper()
	type allocation struct {
		pair ScopeEnrollment
		err  error
	}
	const callers = 5
	results := make(chan allocation, callers)
	for range callers {
		go func() {
			pair, err := registrar.Allocate(t.Context(), scope)
			results <- allocation{pair: pair, err: err}
		}()
	}
	var outcome error
	for range callers {
		result := <-results
		if result.err != nil {
			outcome = errors.Join(outcome, result.err)
			continue
		}
		if expected == (ScopeEnrollment{}) {
			expected = result.pair
		}
		if result.pair != expected {
			outcome = errors.Join(outcome, fmt.Errorf("concurrent pair %+v, expected %+v", result.pair, expected))
		}
	}
	providerTestError(t, outcome, nil)
	return expected
}

func providerTestError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
}

func providerTestSQLState(t *testing.T, conn *pgx.Conn, state, sql string, args ...any) {
	t.Helper()
	_, err := conn.Exec(t.Context(), sql, args...)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != state {
		t.Fatalf("expected PostgreSQL %s for %s, got %v", state, sql, err)
	}
}
