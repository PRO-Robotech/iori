// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDatabaseOrderScopeQualificationPostgres(t *testing.T) {
	f := newEnrollmentFixture(t)
	ctx := t.Context()
	const group = "iori_db_order_qualification"
	f.exec(f.dba, `CREATE ROLE iori_db_order_qualification NOLOGIN NOINHERIT;
		GRANT CONNECT ON DATABASE iori_scope_enrollment_test TO iori_db_order_qualification;
		CREATE ROLE iori_db_order_scope_directory LOGIN NOINHERIT;
		GRANT CONNECT ON DATABASE iori_scope_enrollment_test TO iori_db_order_scope_directory;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_scope_directory;`)
	f.logins = append(f.logins, scopeDirectoryLogin)
	f.exec(f.connect("iori_scope_fixture_installer", f.database), qualificationSQL)
	firstScope, secondScope, collision := enrollmentTestScope(71), enrollmentTestScope(72), enrollmentTestScope(73)
	installScopeProviderFixture(f, firstScope.InstallationID)
	f.exec(f.dba, "BEGIN;\n"+scopeDirectorySQL+"\nCOMMIT;")
	defer func() { f.logins = append(f.logins, "iori_db_order_scope_provider", group) }()
	for _, scope := range []Scope{firstScope, secondScope, collision} {
		seedProviderEnvironment(f, scope, true, true, true)
	}
	wal := new(fixtureWAL)
	confirm := func(_ context.Context, scope Scope) (time.Time, error) {
		if scope == firstScope || scope == secondScope || scope == collision {
			return time.Now().Add(time.Minute), nil
		}
		return time.Time{}, nil
	}
	r, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), firstScope.InstallationID, wal, ScopeEnrollmentVerifiers{
		ConfirmEnvironment: confirm,
		Enroll: func(_ context.Context, pair ScopeEnrollment, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(evidence, fixtureProof("enroll", pair)))
		},
		Retire: func(_ context.Context, pair ScopeEnrollment, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(evidence, fixtureProof("retire", pair)))
		},
	})
	providerTestError(t, err, nil)
	t.Cleanup(r.Close)

	expected, err := ScopeQualificationLoginName(collision, 1)
	providerTestError(t, err, nil)
	f.login(expected, "")
	_, err = r.Allocate(ctx, collision)
	providerTestError(t, err, ErrConflict)
	if f.rows("scope_provider_pairs") != 0 || f.rows("scope_provider_qualifications") != 0 {
		t.Fatal("a foreign qualification role left a partial allocation")
	}

	directory := f.pool(scopeDirectoryLogin)
	load := func(scope Scope) (ScopeEnrollment, ScopeLogin, error) {
		return ResolveScopeQualification(ctx, directory, scope, wal, confirm)
	}
	allocate := func(scope Scope) (ScopeEnrollment, ScopeLogin) {
		t.Helper()
		pair, err := r.Allocate(ctx, scope)
		providerTestError(t, err, nil)
		name, err := ScopeQualificationLoginName(scope, pair.Generation)
		providerTestError(t, err, nil)
		f.logins = append(f.logins, pair.Writer.Name, pair.Reader.Name, name)
		if _, _, err := load(scope); !errors.Is(err, ErrNotFound) {
			t.Fatalf("allocated roles became visible before enrollment: %v", err)
		}
		providerTestError(t, r.Enroll(ctx, pair, fixtureProof("enroll", pair)), nil)
		got, login, err := load(scope)
		if err != nil || got != pair || login.Name != name || login.OID != f.catalogScopeProviderLogin(t, name) {
			t.Fatalf("enrolled qualification did not preserve native names and OIDs: %+v %+v (%v)", got, login, err)
		}
		return pair, login
	}
	first, qualifier := allocate(firstScope)
	second, anotherQualifier := allocate(secondScope)
	if qualifier == anotherQualifier || f.rows("scope_provider_qualifications") != 2 {
		t.Fatal("different Environments share a qualification login")
	}
	repeat, err := r.Allocate(ctx, firstScope)
	if err != nil || repeat != first || f.rows("scope_provider_qualifications") != 2 {
		t.Fatalf("repeat allocation changed native enrollment: %+v (%v)", repeat, err)
	}

	wal.unavailable.Store(true)
	_, _, err = load(first.Scope)
	providerTestError(t, err, ErrUnavailable)
	wal.unavailable.Store(false)
	_, _, err = load(enrollmentTestScope(74))
	providerTestError(t, err, ErrDenied)

	f.exec(f.dba, "GRANT iori_db_order_metadata TO "+pgx.Identifier{qualifier.Name}.Sanitize())
	_, err = r.Allocate(ctx, first.Scope)
	providerTestError(t, err, ErrConflict)
	_, _, err = load(first.Scope)
	providerTestError(t, err, ErrUnavailable)
	f.exec(f.dba, "REVOKE iori_db_order_metadata FROM "+pgx.Identifier{qualifier.Name}.Sanitize())
	f.exec(f.dba, "ALTER ROLE "+pgx.Identifier{qualifier.Name}.Sanitize()+" PASSWORD 'isolated-test-drift'")
	_, _, err = load(first.Scope)
	providerTestError(t, err, ErrUnavailable)
	f.exec(f.dba, "ALTER ROLE "+pgx.Identifier{qualifier.Name}.Sanitize()+" PASSWORD NULL")
	_, _, err = load(first.Scope)
	providerTestError(t, err, nil)

	firstWriter, secondWriter := f.writer(first, wal), f.writer(second, wal)
	order := acceptEffectOrder(t, firstWriter, first.Scope, "primary", 71)
	foreign := acceptEffectOrder(t, secondWriter, second.Scope, "foreign", 72)
	f.exec(f.dba, `ALTER TABLE iori_db_order.orders ADD COLUMN later_private_metadata text`)
	untls := f.connect(qualifier.Name, f.database)
	var orders int
	err = untls.QueryRow(ctx, `SELECT count(*) FROM iori_db_order.orders`).Scan(&orders)
	if err != nil || orders != 0 {
		t.Fatalf("qualification RLS accepted a session without a certificate: %d (%v)", orders, err)
	}
	providerTestError(t, untls.Close(ctx), nil)
	firstWriter.Close()
	secondWriter.Close()
	f.awaitScopeSessionsClosed(t, first)

	t.Run("native certificate and retirement", func(t *testing.T) {
		certs := os.Getenv("IORI_SCOPE_QUALIFICATION_TLS_DIR")
		if certs == "" {
			t.Skip("requires the isolated PostgreSQL qualification certificate fixture")
		}
		cfg := f.tlsPool(qualifier.Name, "qualification", certs)
		probe, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
		providerTestError(t, err, nil)
		var certificate, authorized bool
		err = probe.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()
			AND ssl AND client_dn IS NOT NULL), iori_db_order.scope_matches($1,$2,$3,$4,$5)`, scopeArgs(first.Scope)...).Scan(&certificate, &authorized)
		providerTestError(t, probe.Close(ctx), nil)
		if err != nil || !certificate || !authorized {
			t.Fatalf("native qualification scope is unavailable: certificate=%v scope=%v (%v)", certificate, authorized, err)
		}
		reader, err := OpenQualificationReader(ctx, cfg, first.Scope, new(enrollmentTLSWAL))
		providerTestError(t, err, nil)
		t.Cleanup(reader.Close)
		state, err := reader.Read(ctx, order)
		if err != nil || state.Accepted.Key != order.Key || state.Frozen || state.Closed {
			t.Fatalf("qualified login did not read its exact accepted state: %+v (%v)", state, err)
		}
		if state, err := reader.Read(ctx, foreign); !errors.Is(err, ErrDenied) || state != (QualificationOrder{}) {
			t.Fatalf("foreign order released state: %+v (%v)", state, err)
		}
		if err := reader.registry.pool.QueryRow(ctx, `SELECT count(*) FROM iori_db_order.orders`).Scan(&orders); err != nil || orders != 1 {
			t.Fatalf("native RLS did not isolate this scope: %d (%v)", orders, err)
		}
		for _, denied := range []string{
			`SELECT later_private_metadata FROM iori_db_order.orders`,
			`SELECT plan FROM iori_db_order.effect_plans`,
			`SELECT proof_digest FROM iori_db_order.effect_closures`,
			`UPDATE iori_db_order.orders SET class='postgres-small'`,
			`SELECT * FROM iori_db_order.scope_provider_qualifications`,
			`SET ROLE iori_db_order_qualification`,
		} {
			if _, err := reader.registry.pool.Exec(ctx, denied); err == nil {
				t.Fatalf("qualification could execute %s", denied)
			}
		}
		reader.Close()
		if wrong, err := OpenQualificationReader(ctx, f.tlsPool(qualifier.Name, "writer", certs), first.Scope, new(enrollmentTLSWAL)); err == nil || wrong != nil {
			t.Fatal("qualification login accepted the writer certificate")
		}
		if wrong, err := OpenQualificationReader(ctx, f.tlsPool(anotherQualifier.Name, "qualification", certs), first.Scope, new(enrollmentTLSWAL)); err == nil || wrong != nil {
			t.Fatal("the neighboring qualification login authenticated to this scope")
		}

		session, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
		providerTestError(t, err, nil)
		t.Cleanup(func() { _ = session.Close(context.Background()) })
		marker := fixtureProof("retire", first)
		providerTestError(t, r.Retire(ctx, first, marker), ErrUnavailable)
		if f.rows("runtime_scope_retirements") != 0 {
			t.Fatal("retired the parent while a qualification session was still active")
		}
		var canLogin bool
		err = f.dba.QueryRow(ctx, `SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE oid=$1`, qualifier.OID).Scan(&canLogin)
		if err != nil || canLogin {
			t.Fatalf("retirement did not fence the native qualification login: %v (%v)", canLogin, err)
		}
		if err := session.QueryRow(ctx, `SELECT count(*) FROM iori_db_order.orders`).Scan(&orders); err != nil || orders != 0 {
			t.Fatalf("a fenced live session still saw order rows: %d (%v)", orders, err)
		}
		providerTestError(t, session.Close(ctx), nil)
		f.awaitScopeSessionsClosed(t, ScopeEnrollment{Writer: qualifier, Reader: first.Writer})
		providerTestError(t, r.Retire(ctx, first, marker), nil)
		_, _, err = load(first.Scope)
		providerTestError(t, err, ErrNotFound)
		next, newQualifier := allocate(first.Scope)
		if next.Generation != first.Generation+1 || newQualifier == qualifier || f.rows("runtime_scope_retirements") != 2 {
			t.Fatal("rotation reused the retired qualification identity")
		}
	})

	// Recreating the name does not restore the immutable catalog identity.
	f.exec(f.dba, "DROP ROLE "+pgx.Identifier{anotherQualifier.Name}.Sanitize())
	replaced := f.login(anotherQualifier.Name, "IN ROLE "+group)
	// The original generated login already appears in fixture cleanup.
	f.logins = f.logins[:len(f.logins)-1]
	if replaced.OID == anotherQualifier.OID {
		t.Fatal("test did not replace the qualification lifetime")
	}
	_, _, err = load(second.Scope)
	providerTestError(t, err, ErrUnavailable)
}
