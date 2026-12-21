// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	_ "embed"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

//go:embed scope_directory_enrollment.sql
var scopeDirectoryEnrollmentSQL string

//go:embed scope_directory_enrollment_witness.sql
var scopeDirectoryEnrollmentWitnessSQL string

func TestScopeDirectoryEnrollmentAPIPostgres(t *testing.T) {
	ctx := t.Context()
	f := newEnrollmentFixture(t)
	scope, neighbor, pending := enrollmentTestScope(71), enrollmentTestScope(72), enrollmentTestScope(73)
	installScopeProviderFixture(f, scope.InstallationID)
	defer func() { f.logins = append(f.logins, "iori_db_order_scope_provider") }()
	f.login(scopeDirectoryLogin, "NOINHERIT")
	f.login(scopeEnrollmentAPILogin, "")
	f.exec(f.dba, `GRANT CONNECT ON DATABASE iori_scope_enrollment_test TO iori_db_order_scope_directory, iori_api;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_scope_directory, iori_api`)
	f.exec(f.dba, "BEGIN;\n"+scopeDirectorySQL+"\n"+scopeDirectoryEnrollmentSQL+"\n"+scopeDirectoryEnrollmentWitnessSQL+"\nCOMMIT;")
	for _, item := range []Scope{scope, neighbor, pending} {
		seedProviderEnvironment(f, item, true, true, true)
	}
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
	pool, err := pgxpool.NewWithConfig(ctx, f.pool(scopeEnrollmentAPILogin))
	providerTestError(t, err, nil)
	t.Cleanup(pool.Close)
	api, err := NewScopeEnrollmentDirectory(scope.InstallationID, pool, wal)
	providerTestError(t, err, nil)
	directory := f.pool(scopeDirectoryLogin)
	checkGrants := func(want error) {
		t.Helper()
		providerTestError(t, observeDirectoryReadiness(ctx, directory, wal, confirmEnrollmentAPIGrants), want)
	}
	checkGrants(nil)
	const listFunction = "iori_db_order.list_scope_directory_enrollment_candidates(text,text,text,text,text,integer)"
	f.exec(f.dba, "REVOKE EXECUTE ON FUNCTION "+listFunction+" FROM iori_api")
	checkGrants(ErrUnavailable)
	f.exec(f.dba, "GRANT EXECUTE ON FUNCTION "+listFunction+" TO iori_api")
	checkGrants(nil)
	for _, sig := range []string{
		"iori_db_order.lookup_scope_directory_enrollment(text,text,text,text,text)",
		"iori_db_order.lock_scope_enrollment_witness_pair(text,text,text,text,text,uuid)",
	} {
		f.exec(f.dba, "REVOKE EXECUTE ON FUNCTION "+sig+" FROM iori_api")
		checkGrants(ErrUnavailable)
		f.exec(f.dba, "GRANT EXECUTE ON FUNCTION "+sig+" TO iori_api")
		checkGrants(nil)
	}

	allocate := func(t *testing.T, scope Scope) ScopeEnrollment {
		t.Helper()
		pair, err := registrar.Allocate(t.Context(), scope)
		providerTestError(t, err, nil)
		f.logins = append(f.logins, pair.Writer.Name, pair.Reader.Name)
		return pair
	}
	enroll := func(t *testing.T, pair ScopeEnrollment) string {
		t.Helper()
		proof := fixtureProof("enroll", pair)
		providerTestError(t, registrar.Enroll(t.Context(), pair, proof), nil)
		approval, err := registrar.ConfirmEnrolled(t.Context(), pair, proof)
		providerTestError(t, err, nil)
		generation, err := registrar.ConfirmOpenBaoEnrollmentGeneration(t.Context(), pair, proof, approval)
		providerTestError(t, err, nil)
		return generation
	}
	read := func(t *testing.T, directory *ScopeEnrollmentDirectory, scope Scope, check ScopeDirectoryConfirm, expected string, want error) {
		t.Helper()
		result, err := directory.Resolve(t.Context(), scope, check)
		providerTestError(t, err, want)
		if want != nil {
			if result != (ScopeEnrollmentObservation{}) {
				t.Fatalf("unsuccessful resolver returned an observation: %+v", result)
			}
			return
		}
		if result.Scope != scope || result.OpenBaoGeneration != expected || result.WALGeneration != 1 ||
			!result.ObservedAt.Before(result.ValidUntil) || result.ValidUntil.Sub(result.ObservedAt) > DatabaseProviderProbeLifetime {
			t.Fatalf("wrong exact enrollment observation: %+v", result)
		}
	}
	page := func(t *testing.T, directory *ScopeEnrollmentDirectory, after store.Address, limit int, expected ...store.Address) {
		t.Helper()
		got, err := directory.ListCandidates(t.Context(), after, limit)
		providerTestError(t, err, nil)
		if !slices.Equal(got, expected) {
			t.Fatalf("got candidate addresses %+v, want %+v", got, expected)
		}
	}

	page(t, api, store.Address{}, 8)
	pair := allocate(t, scope)
	allocate(t, pending)
	read(t, api, scope, confirm, "", ErrNotFound)
	page(t, api, store.Address{}, 8)
	generation := enroll(t, pair)
	neighborPair := allocate(t, neighbor)
	neighborGeneration := enroll(t, neighborPair)
	page(t, api, store.Address{}, 1, scope.Address)
	page(t, api, scope.Address, 1, neighbor.Address)
	page(t, api, neighbor.Address, 1)
	read(t, api, scope, confirm, generation, nil)
	read(t, api, neighbor, confirm, neighborGeneration, nil)
	t.Run("witness transaction holds the exact enrollment pair", func(t *testing.T) {
		providerTestError(t, store.WithWAL(t.Context(), pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			providerTestError(t, api.LockCurrentPair(t.Context(), tx, scope, neighborGeneration), ErrUnavailable)
			return true, api.LockCurrentPair(t.Context(), tx, scope, generation)
		}), nil)
	})
	foreign := scope
	foreign.InstallationID = "other-installation"
	read(t, api, foreign, confirm, "", ErrDenied)
	foreignAPI, err := NewScopeEnrollmentDirectory(foreign.InstallationID, pool, wal)
	providerTestError(t, err, nil)
	page(t, foreignAPI, store.Address{}, 8)
	read(t, foreignAPI, foreign, confirm, "", ErrNotFound)

	t.Run("API has only exact order registry reads", func(t *testing.T) {
		limited := f.connect(scopeEnrollmentAPILogin, f.database)
		for _, query := range []string{
			`SELECT * FROM iori_db_order.runtime_scopes`,
			`SELECT * FROM iori_db_order.scope_provider_pairs`,
			`UPDATE iori_db_order.scope_provider_pairs SET generation = 1`,
			`SELECT * FROM iori_db_order.allocate_scope_provider_pair($1,$2,$3,$4,$5)`,
			`SELECT * FROM iori_db_order.lookup_scope_directory($1,$2,$3,$4,$5)`,
			`SELECT * FROM iori_db_order.lookup_scope_directory_pair($1,$2,$3,$4,$5)`,
		} {
			var args []any
			if strings.Contains(query, "$1") {
				args = scopeArgs(scope)
			}
			providerTestSQLState(t, limited, "42501", query, args...)
		}
		for _, user := range []string{scopeRegistrarLogin, scopeDirectoryLogin, pair.Reader.Name} {
			conn := f.connect(user, f.database)
			defer func() { _ = conn.Close(context.Background()) }()
			providerTestSQLState(t, conn, "42501", `SELECT *
				FROM iori_db_order.lookup_scope_directory_enrollment($1,$2,$3,$4,$5)`, scopeArgs(scope)...)
			providerTestSQLState(t, conn, "42501", `SELECT *
				FROM iori_db_order.list_scope_directory_enrollment_candidates($1,$2,$3,$4,$5,8)`, scopeArgs(scope)...)
		}
		var status string
		err := limited.QueryRow(t.Context(), `SELECT outcome
			FROM iori_db_order.lookup_scope_directory_enrollment($1,$2,$3,$4,$5)`, scopeArgs(scope)...).Scan(&status)
		providerTestError(t, err, nil)
		if status != "unavailable" {
			t.Fatalf("read-write transaction returned an enrollment: %q", status)
		}
		// The existing directory still returns the exact role pair.
		current, err := ResolveScopeDirectory(t.Context(), f.pool(scopeDirectoryLogin), scope, wal, confirm)
		providerTestError(t, err, nil)
		if current != pair {
			t.Fatalf("legacy directory changed the pair: %+v", current)
		}
	})

	t.Run("WAL confirmation is required on both paths", func(t *testing.T) {
		wal.unavailable.Store(true)
		defer wal.unavailable.Store(false)
		read(t, api, scope, confirm, "", ErrUnavailable)
		addresses, err := api.ListCandidates(t.Context(), store.Address{}, 8)
		providerTestError(t, err, ErrUnavailable)
		if addresses != nil {
			t.Fatal("unconfirmed candidate page")
		}
	})

	onClosing := func(change func(context.Context) error) ScopeDirectoryConfirm {
		var passes int
		return func(ctx context.Context, scope Scope) (time.Time, error) {
			passes++
			if passes == 2 {
				if err := change(ctx); err != nil {
					return time.Time{}, err
				}
			}
			return confirm(ctx, scope)
		}
	}
	t.Run("the closing API check rejects a changed assignment", func(t *testing.T) {
		read(t, api, scope, onClosing(func(context.Context) error { return ErrDenied }), "", ErrDenied)
	})
	t.Run("exact lookup cannot pass an exclusive lifecycle lock", func(t *testing.T) {
		tx, err := f.dba.Begin(t.Context())
		providerTestError(t, err, nil)
		defer func() { _ = tx.Rollback(context.Background()) }()
		_, err = tx.Exec(t.Context(), `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
			'iori/database-order/scope-enrollment/v1',$1::text,$2::text,$3::text,$4::text,$5::text)::text,0))`, scopeArgs(scope)...)
		providerTestError(t, err, nil)
		read(t, api, scope, confirm, "", ErrUnavailable)
		read(t, api, neighbor, confirm, neighborGeneration, nil)
	})
	for _, role := range []ScopeLogin{pair.Writer, pair.Reader} {
		t.Run("cannot substitute "+role.Name, func(t *testing.T) {
			original := pgx.Identifier{role.Name}.Sanitize()
			displaced := pgx.Identifier{"displaced_scope_login"}.Sanitize()
			var replaced bool
			t.Cleanup(func() {
				if replaced {
					_, err := f.dba.Exec(context.WithoutCancel(t.Context()), "DROP ROLE "+original+"; ALTER ROLE "+displaced+" RENAME TO "+original)
					providerTestError(t, err, nil)
				}
			})
			reader := onClosing(func(ctx context.Context) error {
				_, err := f.dba.Exec(ctx, "ALTER ROLE "+original+" RENAME TO "+displaced+"; CREATE ROLE "+original+" LOGIN")
				replaced = err == nil
				return err
			})
			read(t, api, scope, reader, "", ErrUnavailable)
			if observed := f.catalogScopeProviderLogin(t, role.Name); observed == 0 || observed == role.OID {
				t.Fatal("closing callback did not replace the role's OID")
			}
			f.exec(f.dba, "DROP ROLE "+original+"; ALTER ROLE "+displaced+" RENAME TO "+original)
			replaced = false
			read(t, api, scope, confirm, generation, nil)
		})
	}
	t.Run("lost canonical Environment invalidates the pair", func(t *testing.T) {
		reader := onClosing(func(ctx context.Context) error {
			_, err := f.dba.Exec(ctx, `DELETE FROM iori.test_scope_environments WHERE environment_id = $1`, scope.Address.EnvironmentID)
			return err
		})
		read(t, api, scope, reader, "", ErrUnavailable)
		read(t, api, scope, confirm, "", ErrNotFound)
		read(t, api, neighbor, confirm, neighborGeneration, nil)
		seedProviderEnvironment(f, scope, true, true, true)
	})
	t.Run("retired pair has no candidate and a rotated pair keeps its own UUID", func(t *testing.T) {
		providerTestError(t, registrar.fenceAllocated(t.Context(), pair, time.Now().Add(15*time.Second)), nil)
		providerTestError(t, registrar.Retire(t.Context(), pair, fixtureProof("retire", pair)), nil)
		page(t, api, store.Address{}, 8, neighbor.Address)
		read(t, api, scope, confirm, "", ErrNotFound)
		rotated := allocate(t, scope)
		rotatedGeneration := enroll(t, rotated)
		if rotatedGeneration == generation {
			t.Fatal("a replacement enrollment reused the retired UUID")
		}
		restarted, err := NewScopeEnrollmentDirectory(scope.InstallationID, pool, wal)
		providerTestError(t, err, nil)
		read(t, restarted, scope, confirm, rotatedGeneration, nil)
		page(t, restarted, store.Address{}, 8, scope.Address, neighbor.Address)
	})
}
