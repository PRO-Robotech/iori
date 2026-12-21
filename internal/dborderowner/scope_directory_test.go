// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	_ "embed"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

//go:embed scope_directory.sql
var scopeDirectorySQL string

func TestDatabaseOrderScopeDirectoryPostgres(t *testing.T) {
	ctx := t.Context()
	f := newEnrollmentFixture(t)
	scope, neighbor := enrollmentTestScope(71), enrollmentTestScope(72)
	installScopeProviderFixture(f, scope.InstallationID)
	defer func() { f.logins = append(f.logins, "iori_db_order_scope_provider") }()
	f.login(scopeDirectoryLogin, "NOINHERIT")
	f.exec(f.dba, `GRANT CONNECT ON DATABASE iori_scope_enrollment_test TO iori_db_order_scope_directory;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_scope_directory`)
	f.exec(f.dba, "BEGIN;\n"+scopeDirectorySQL+"\nCOMMIT;")
	seedProviderEnvironment(f, scope, true, true, true)
	seedProviderEnvironment(f, neighbor, true, true, true)

	confirm := func(_ context.Context, _ Scope) (time.Time, error) { return time.Now().Add(15 * time.Second), nil }
	verifiers := ScopeEnrollmentVerifiers{
		ConfirmEnvironment: confirm,
		Enroll: func(_ context.Context, pair ScopeEnrollment, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("enroll", pair)))
		},
		Retire: func(_ context.Context, pair ScopeEnrollment, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("retire", pair)))
		},
	}
	wal := new(fixtureWAL)
	registrar, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), scope.InstallationID, wal, verifiers)
	providerTestError(t, err, nil)
	t.Cleanup(registrar.Close)
	directory := f.pool(scopeDirectoryLogin)
	t.Run("can check installation before allocating the first pair", func(t *testing.T) {
		providerTestError(t, observeDirectoryReadiness(t.Context(), directory, wal), nil)
		providerTestError(t, ConfirmScopeDirectoryReadiness(t.Context(), directory, wal), ErrUnavailable)
		unavailable := new(fixtureWAL)
		unavailable.unavailable.Store(true)
		providerTestError(t, observeDirectoryReadiness(t.Context(), directory, unavailable), ErrUnavailable)
		providerTestError(t, ConfirmScopeDirectoryReadiness(t.Context(), f.pool(scopeRegistrarLogin), wal), ErrInvalid)
	})
	t.Run("all directory checks share the confirmed read-only snapshot", func(t *testing.T) {
		var pid int
		var snapshot string
		seen := 0
		verify := func(ctx context.Context, reader store.QueryRower) error {
			tx, ok := reader.(pgx.Tx)
			if !ok {
				t.Fatal("directory observer was given an unbound connection")
			}
			var currentPID int
			var currentSnapshot, isolation, readOnly string
			const query = `SELECT pg_backend_pid(), pg_current_snapshot()::text,
				current_setting('transaction_isolation'), current_setting('transaction_read_only')`
			if err := tx.QueryRow(ctx, query).Scan(&currentPID, &currentSnapshot, &isolation, &readOnly); err != nil {
				t.Fatal(err)
			}
			if isolation != "repeatable read" || readOnly != "on" || currentSnapshot == "" ||
				(seen != 0 && (currentPID != pid || currentSnapshot != snapshot)) {
				t.Fatal("directory grants and primary were not observed in a single read-only snapshot")
			}
			pid, snapshot = currentPID, currentSnapshot
			seen++
			return nil
		}
		providerTestError(t, observeDirectoryReadiness(t.Context(), directory, wal, verify, verify), nil)
		if seen != 2 {
			t.Fatal("skipped a directory observation")
		}
	})
	resolve := func(t *testing.T, scope Scope, expected ScopeEnrollment, want error) {
		t.Helper()
		got, err := ResolveScopeDirectory(t.Context(), directory, scope, wal, confirm)
		providerTestError(t, err, want)
		if got != expected {
			t.Fatalf("scope %v: got %+v, expected %+v", scope, got, expected)
		}
	}
	allocate := func(t *testing.T, scope Scope) ScopeEnrollment {
		t.Helper()
		pair, err := registrar.Allocate(t.Context(), scope)
		providerTestError(t, err, nil)
		f.logins = append(f.logins, pair.Writer.Name, pair.Reader.Name)
		return pair
	}
	enroll := func(t *testing.T, pair ScopeEnrollment) {
		t.Helper()
		providerTestError(t, registrar.Enroll(t.Context(), pair, fixtureProof("enroll", pair)), nil)
	}
	var absent ScopeEnrollment
	resolve(t, scope, absent, ErrNotFound)
	pair := allocate(t, scope)
	resolve(t, scope, absent, ErrNotFound)
	enroll(t, pair)
	peer := allocate(t, neighbor)
	enroll(t, peer)
	resolve(t, scope, pair, nil)
	resolve(t, neighbor, peer, nil)
	differentInstallation, differentAccount, differentProject, differentApplication, differentEnvironment := scope, scope, scope, scope, scope
	differentInstallation.InstallationID = "different-installation"
	differentAccount.Address.AccountID = neighbor.Address.AccountID
	differentProject.Address.ProjectID = neighbor.Address.ProjectID
	differentApplication.Address.ApplicationID = neighbor.Address.ApplicationID
	differentEnvironment.Address.EnvironmentID = neighbor.Address.EnvironmentID
	for _, different := range []Scope{differentInstallation, differentAccount, differentProject, differentApplication, differentEnvironment} {
		resolve(t, different, absent, ErrNotFound)
	}

	const lookup = `SELECT outcome FROM iori_db_order.lookup_scope_directory($1,$2,$3,$4,$5)`
	t.Run("directory login only", func(t *testing.T) {
		limited := f.connect(scopeDirectoryLogin, f.database)
		registrar := f.connect(scopeRegistrarLogin, f.database)
		reader := f.connect(pair.Reader.Name, f.database)
		defer func() { _ = reader.Close(context.Background()) }()
		for _, conn := range []*pgx.Conn{registrar, reader} {
			providerTestSQLState(t, conn, "42501", lookup, scopeArgs(scope)...)
		}
		for _, sql := range []string{
			`SELECT * FROM iori_db_order.orders`,
			`SELECT * FROM iori_db_order.runtime_scopes`,
			`SELECT * FROM iori_db_order.scope_provider_pairs`,
			`SELECT * FROM iori_db_order.scope_provider_enrollments`,
			`SELECT * FROM iori_db_order.scope_provider_passwordless`,
			`SELECT * FROM pg_catalog.pg_authid`,
			`SELECT * FROM iori.locate_environment_registration('forbidden')`,
			`SELECT * FROM iori_db_order.allocate_scope_provider_pair('forbidden','forbidden','forbidden','forbidden','forbidden')`,
			`SET ROLE iori_db_order_scope_provider`,
			`SET ROLE iori_db_order_metadata`,
			`CREATE ROLE iori_scope_directory_unexpected NOLOGIN`,
		} {
			providerTestSQLState(t, limited, "42501", sql)
		}
	})

	t.Run("directory lookup rejects excess privileges", func(t *testing.T) {
		limited := f.connect(scopeDirectoryLogin, f.database)
		const query = `SELECT outcome, generation IS NULL AND writer_oid IS NULL AND writer_name IS NULL
			AND reader_oid IS NULL AND reader_name IS NULL AND qualifier_oid IS NULL AND qualifier_name IS NULL
			FROM iori_db_order.lookup_scope_directory($1,$2,$3,$4,$5)`
		assertLookup := func(t *testing.T, expected string, expectedEmpty bool) {
			t.Helper()
			var outcome string
			var empty bool
			err := limited.QueryRow(t.Context(), query, scopeArgs(scope)...).Scan(&outcome, &empty)
			if err != nil || outcome != expected || empty != expectedEmpty {
				t.Fatalf("lookup outcome=%q empty=%v: %v; want outcome=%q empty=%v", outcome, empty, err, expected, expectedEmpty)
			}
		}
		assertLookup(t, "ok", false)
		for _, test := range []struct{ name, privilege string }{
			{"table SELECT", "SELECT ON iori_db_order.scope_provider_pairs"},
			{"function EXECUTE", "EXECUTE ON FUNCTION iori_db_order.scope_matches(text,text,text,text,text)"},
		} {
			t.Run(test.name, func(t *testing.T) {
				f.exec(f.dba, "GRANT "+test.privilege+" TO iori_db_order_scope_directory")
				defer f.exec(f.dba, "REVOKE "+test.privilege+" FROM iori_db_order_scope_directory")
				resolve(t, scope, absent, ErrUnavailable)
				assertLookup(t, "unavailable", true)
			})
			resolve(t, scope, pair, nil)
			assertLookup(t, "ok", false)
		}
	})

	t.Run("requires live authority on both sides and independent WAL", func(t *testing.T) {
		for _, test := range []struct {
			name     string
			called   int
			expired  int
			denied   int
			loseWAL  bool
			expected ScopeEnrollment
			want     error
		}{
			{name: "success", called: 2, expected: pair},
			{name: "denied before SQL", called: 1, denied: 1, want: ErrDenied},
			{name: "expired before SQL", called: 1, expired: 1, want: ErrUnavailable},
			{name: "denied after SQL", called: 2, denied: 2, want: ErrDenied},
			{name: "expired after SQL", called: 2, expired: 2, want: ErrUnavailable},
			{name: "unconfirmed WAL", called: 1, loseWAL: true, want: ErrUnavailable},
		} {
			t.Run(test.name, func(t *testing.T) {
				count := 0
				wal.unavailable.Store(test.loseWAL)
				defer wal.unavailable.Store(false)
				got, err := ResolveScopeDirectory(t.Context(), directory, scope, wal, func(_ context.Context, bound Scope) (time.Time, error) {
					if bound != scope {
						t.Fatalf("confirmed a different scope: %+v", bound)
					}
					count++
					switch count {
					case test.denied:
						return time.Time{}, nil
					case test.expired:
						return time.Now().Add(-time.Second), nil
					default:
						return time.Now().Add(15 * time.Second), nil
					}
				})
				providerTestError(t, err, test.want)
				if count != test.called || got != test.expected {
					t.Fatalf("confirmations=%d result=%+v, expected %d and %+v", count, got, test.called, test.expected)
				}
			})
		}
	})

	t.Run("registration and catalog drift", func(t *testing.T) {
		changeRegistration := func(query string) {
			t.Helper()
			_, err := f.dba.Exec(t.Context(), query, scope.Address.EnvironmentID)
			providerTestError(t, err, nil)
		}
		changeRegistration(`UPDATE iori.test_scope_environments SET parent_confirmed=false WHERE environment_id=$1`)
		resolve(t, scope, absent, ErrNotFound)
		changeRegistration(`UPDATE iori.test_scope_environments SET parent_confirmed=true WHERE environment_id=$1`)
		writerName := pgx.Identifier{pair.Writer.Name}.Sanitize()
		readerName := pgx.Identifier{pair.Reader.Name}.Sanitize()
		f.exec(f.dba, `ALTER ROLE `+writerName+` PASSWORD 'isolated directory catalog fixture'`)
		resolve(t, scope, absent, ErrUnavailable)
		f.exec(f.dba, `ALTER ROLE `+writerName+` PASSWORD NULL`)
		f.exec(f.dba, `GRANT iori_db_order_effect_runtime TO `+readerName)
		resolve(t, scope, absent, ErrUnavailable)
		f.exec(f.dba, `REVOKE iori_db_order_effect_runtime FROM `+readerName)
		backup := pgx.Identifier{"iori_scope_directory_previous"}.Sanitize()
		f.exec(f.dba, `ALTER ROLE `+readerName+` RENAME TO `+backup)
		defer f.exec(f.dba, `ALTER ROLE `+backup+` RENAME TO `+readerName)
		f.exec(f.dba, `CREATE ROLE `+readerName+` LOGIN IN ROLE iori_db_order_metadata`)
		defer f.exec(f.dba, `DROP ROLE `+readerName)
		resolve(t, scope, absent, ErrUnavailable)
		resolve(t, neighbor, peer, nil)
	})

	t.Run("lifecycle lock, fence and rotation", func(t *testing.T) {
		tx, err := f.dba.Begin(t.Context())
		providerTestError(t, err, nil)
		defer func() { _ = tx.Rollback(context.Background()) }()
		_, err = tx.Exec(t.Context(), `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
			'iori/database-order/scope-enrollment/v1',$1::text,$2::text,$3::text,$4::text,$5::text)::text,0))`, scopeArgs(scope)...)
		providerTestError(t, err, nil)
		resolve(t, scope, absent, ErrUnavailable)
		resolve(t, neighbor, peer, nil)
		providerTestError(t, tx.Rollback(t.Context()), nil)
		providerTestError(t, registrar.fenceAllocated(t.Context(), pair, time.Now().Add(15*time.Second)), nil)
		resolve(t, scope, absent, ErrUnavailable)
		providerTestError(t, registrar.Retire(t.Context(), pair, fixtureProof("retire", pair)), nil)
		resolve(t, scope, absent, ErrNotFound)
		next := allocate(t, scope)
		if next.Generation != pair.Generation+1 || next.Writer == pair.Writer || next.Reader == pair.Reader {
			t.Fatalf("rotation returned %+v, previous pair %+v", next, pair)
		}
		resolve(t, scope, absent, ErrNotFound)
		enroll(t, next)
		resolve(t, scope, next, nil)
	})

	t.Run("standby cannot resolve even with a replayed active pair", func(t *testing.T) {
		bin := os.Getenv("IORI_SCOPE_PROVIDER_RESTART_BINDIR")
		if bin == "" {
			t.Skip("requires PostgreSQL 18 executables (IORI_SCOPE_PROVIDER_RESTART_BINDIR)")
		}
		standby := startScopeProviderStandby(t, f, bin)
		limited := standby.connect(scopeDirectoryLogin, f.database)
		var outcome string
		if err := limited.QueryRow(t.Context(), lookup, scopeArgs(neighbor)...).Scan(&outcome); err != nil || outcome != "unavailable" {
			t.Fatalf("standby returned %q: %v", outcome, err)
		}
		got, err := ResolveScopeDirectory(t.Context(), standby.pool(scopeDirectoryLogin), neighbor, wal, confirm)
		providerTestError(t, err, ErrUnavailable)
		if got != absent {
			t.Fatalf("standby returned an enrollment: %+v", got)
		}
	})
}
