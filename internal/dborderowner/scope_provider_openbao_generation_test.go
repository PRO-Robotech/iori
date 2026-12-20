// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const selectScopeProviderOpenBaoGeneration = `SELECT iori_db_order.confirm_scope_provider_openbao_generation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)::text`

func TestDatabaseOrderScopeProviderOpenBaoGenerationPostgres(t *testing.T) {
	ctx := t.Context()
	f := newEnrollmentFixture(t)
	scope, neighbor := enrollmentTestScope(89), enrollmentTestScope(90)
	installScopeProviderFixture(f, scope.InstallationID)
	defer func() { f.logins = append(f.logins, "iori_db_order_scope_provider") }()
	seedProviderEnvironment(f, scope, true, true, true)
	seedProviderEnvironment(f, neighbor, true, true, true)
	wal := new(providerTestWAL)
	open := func() *ScopeRegistrar {
		t.Helper()
		registrar, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), scope.InstallationID, wal, openBaoGenerationVerifiers())
		providerTestError(t, err, nil)
		t.Cleanup(registrar.Close)
		return registrar
	}
	registrar := open()

	wal.unavailable.Store(true)
	unknown, err := registrar.Allocate(ctx, scope)
	providerTestError(t, err, ErrUnavailable)
	if unknown != (ScopeEnrollment{}) {
		t.Fatal("unconfirmed allocation returned a pair")
	}
	var allocated string
	err = f.dba.QueryRow(ctx, `SELECT openbao_enrollment_generation::text FROM iori_db_order.scope_provider_pairs`).Scan(&allocated)
	if err != nil || !jwsv1.ValidJTI(allocated) {
		t.Fatalf("allocation did not persist a UUIDv4: %v", err)
	}
	registrar.Close()
	wal.unavailable.Store(false)

	registrar = open()
	pair, err := registrar.Allocate(ctx, scope)
	providerTestError(t, err, nil)
	f.logins = append(f.logins, pair.Writer.Name, pair.Reader.Name)
	if f.rows("scope_provider_pairs") != 1 || f.rows("runtime_scopes") != 0 {
		t.Fatal("allocation retry failed to recover the single unregistered pair")
	}

	rawRegistrar := f.connect(scopeRegistrarLogin, f.database)
	checkHidden := func(candidate ScopeEnrollment) {
		t.Helper()
		read, err := rawRegistrar.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
		providerTestError(t, err, nil)
		defer func() { _ = read.Rollback(context.Background()) }()
		var got *string
		err = read.QueryRow(ctx, selectScopeProviderOpenBaoGeneration, scopeProviderPairArgs(candidate)...).Scan(&got)
		if err != nil || got != nil {
			t.Fatalf("readback for a non-current pair returned an identity: %v", err)
		}
	}
	checkHidden(pair)
	proof := fixtureProof("enroll", pair)
	providerTestError(t, registrar.Enroll(ctx, pair, proof), nil)
	approval, err := registrar.ConfirmEnrolled(ctx, pair, proof)
	providerTestError(t, err, nil)
	readGeneration := func(candidate ScopeEnrollment, wal store.WALApproval, want string, wantErr error) {
		t.Helper()
		got, err := registrar.ConfirmOpenBaoEnrollmentGeneration(ctx, candidate, fixtureProof("enroll", candidate), wal)
		providerTestError(t, err, wantErr)
		if got != want {
			t.Fatal("readback returned a different OpenBao generation")
		}
	}
	readGeneration(pair, approval, allocated, nil)
	registrar.Close()
	registrar = open()
	readGeneration(pair, approval, allocated, nil)

	foreign := pair
	foreign.Scope = neighbor
	checkHidden(foreign)
	readGeneration(foreign, approval, "", ErrDenied)
	changed := approval
	changed.Generation++
	readGeneration(pair, changed, "", ErrUnavailable)
	changed = approval
	changed.Standby = "another-wal-channel"
	readGeneration(pair, changed, "", ErrUnavailable)
	wal.unavailable.Store(true)
	readGeneration(pair, approval, "", ErrUnavailable)
	wal.unavailable.Store(false)
	for _, login := range []ScopeLogin{pair.Writer, pair.Reader} {
		conn := f.connect(login.Name, f.database)
		providerTestSQLState(t, conn, "42501", selectScopeProviderOpenBaoGeneration, scopeProviderPairArgs(pair)...)
		providerTestError(t, conn.Close(ctx), nil)
	}
	providerTestSQLState(t, rawRegistrar, "42501", `SELECT openbao_enrollment_generation FROM iori_db_order.scope_provider_pairs`)
	providerTestError(t, registrar.Retire(ctx, pair, fixtureProof("retire", pair)), nil)
	checkHidden(pair)
	if got, err := registrar.ConfirmOpenBaoEnrollmentGeneration(ctx, pair, proof, approval); err == nil || got != "" {
		t.Fatal("retired pair returned its former OpenBao generation")
	}
	next, err := registrar.Allocate(ctx, scope)
	providerTestError(t, err, nil)
	f.logins = append(f.logins, next.Writer.Name, next.Reader.Name)
	providerTestError(t, registrar.Enroll(ctx, next, fixtureProof("enroll", next)), nil)
	replacement, err := registrar.ConfirmOpenBaoEnrollmentGeneration(ctx, next, fixtureProof("enroll", next), approval)
	if err != nil || !jwsv1.ValidJTI(replacement) || replacement == allocated || f.rows("scope_provider_pairs") != 2 {
		t.Fatalf("replacement did not receive a new UUID: %v", err)
	}
}

func TestDatabaseOrderScopeProviderOpenBaoGenerationRejectsExistingPairsPostgres(t *testing.T) {
	ctx := t.Context()
	f := newEnrollmentFixture(t)
	scope := enrollmentTestScope(91)
	installScopeProviderFixtureSQL(f, scope.InstallationID, scopeProviderSQL)
	defer func() { f.logins = append(f.logins, "iori_db_order_scope_provider") }()
	seedProviderEnvironment(f, scope, true, true, true)
	registrar, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), scope.InstallationID, new(providerTestWAL), openBaoGenerationVerifiers())
	providerTestError(t, err, nil)
	defer registrar.Close()
	pair, err := registrar.Allocate(ctx, scope)
	providerTestError(t, err, nil)
	f.logins = append(f.logins, pair.Writer.Name, pair.Reader.Name)
	tx, err := f.dba.Begin(ctx)
	providerTestError(t, err, nil)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(ctx, scopeProviderOpenBaoGenerationSQL, pgx.QueryExecModeSimpleProtocol)
	var rejected *pgconn.PgError
	if !errors.As(err, &rejected) || rejected.Code != "55000" {
		t.Fatalf("adding an OpenBao identity to an existing pair returned %v", err)
	}
	providerTestError(t, tx.Rollback(ctx), nil)
	same, err := registrar.Allocate(ctx, scope)
	if err != nil || same != pair || f.rows("scope_provider_pairs") != 1 {
		t.Fatalf("failed install changed the existing allocation: %v", err)
	}
}

func openBaoGenerationVerifiers() ScopeEnrollmentVerifiers {
	return ScopeEnrollmentVerifiers{
		ConfirmEnvironment: func(context.Context, Scope) (time.Time, error) {
			return time.Now().Add(time.Minute), nil
		},
		Enroll: func(_ context.Context, enrollment ScopeEnrollment, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("enroll", enrollment)))
		},
		Retire: func(_ context.Context, enrollment ScopeEnrollment, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("retire", enrollment)))
		},
	}
}
