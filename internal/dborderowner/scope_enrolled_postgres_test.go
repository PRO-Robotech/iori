// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestDatabaseOrderScopeEnrollmentReadbackPostgres(t *testing.T) {
	ctx := t.Context()
	f := newEnrollmentFixture(t)
	scope := enrollmentTestScope(88)
	installScopeProviderFixture(f, scope.InstallationID)
	defer func() { f.logins = append(f.logins, "iori_db_order_scope_provider") }()
	seedProviderEnvironment(f, scope, true, true, true)
	verifiers := ScopeEnrollmentVerifiers{
		ConfirmEnvironment: func(context.Context, Scope) (time.Time, error) {
			return time.Now().Add(time.Minute), nil
		},
		Enroll: func(context.Context, ScopeEnrollment, []byte) (ProofVerification, error) {
			return fixtureProofVerification(true)
		},
		Retire: func(context.Context, ScopeEnrollment, []byte) (ProofVerification, error) {
			return fixtureProofVerification(false)
		},
	}
	wal := new(providerTestWAL)
	registrar, err := OpenScopeRegistrar(ctx, f.pool(scopeRegistrarLogin), scope.InstallationID, wal, verifiers)
	providerTestError(t, err, nil)
	defer registrar.Close()
	pair, err := registrar.Allocate(ctx, scope)
	providerTestError(t, err, nil)
	f.logins = append(f.logins, pair.Writer.Name, pair.Reader.Name)
	proof := fixtureProof("enroll", pair)
	confirm := func(current ScopeEnrollment, want error) {
		t.Helper()
		approval, err := registrar.ConfirmEnrolled(ctx, current, proof)
		providerTestError(t, err, want)
		if want != nil {
			if approval != (store.WALApproval{}) {
				t.Fatal("rejected registration returned a WAL approval")
			}
			return
		}
		if approval.Generation != 1 || approval.Standby != "database-order-test-standby" ||
			approval.Primary.NodeName != "iori-dl01" || approval.Primary.SystemIdentifier == "" {
			t.Fatal("the registration did not return the confirmed WAL authority")
		}
	}
	confirm(pair, ErrUnavailable)
	if f.rows("runtime_scopes") != 0 {
		t.Fatal("read-only confirmation registered an allocated pair")
	}
	providerTestError(t, registrar.Enroll(ctx, pair, proof), nil)
	confirm(pair, nil)
	if f.rows("runtime_scopes") != 2 || f.rows("scope_provider_pairs") != 1 {
		t.Fatal("read-only confirmation changed the provider enrollment")
	}
	wrongGeneration := pair
	wrongGeneration.Generation++
	confirm(wrongGeneration, ErrDenied)
	wal.unavailable.Store(true)
	confirm(pair, ErrUnavailable)
	wal.unavailable.Store(false)

	blocker, err := f.dba.Begin(ctx)
	providerTestError(t, err, nil)
	defer func() { _ = blocker.Rollback(context.Background()) }()
	const lock = `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
		'iori/database-order/scope-enrollment/v1', $1::text, $2::text, $3::text, $4::text, $5::text)::text, 0))`
	_, err = blocker.Exec(ctx, lock, scopeArgs(scope)...)
	providerTestError(t, err, nil)
	_, err = blocker.Exec(ctx, `UPDATE iori.test_scope_environments SET confirmed=false WHERE environment_id=$1`, scope.Address.EnvironmentID)
	providerTestError(t, err, nil)
	readbackCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		approval, err := registrar.ConfirmEnrolled(readbackCtx, pair, proof)
		if approval != (store.WALApproval{}) {
			t.Error("a revoked registration leaked a stale WAL approval")
		}
		done <- err
	}()
	monitor := f.connect("iori_dl01_admin", f.database)
	const wait = `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks AS lock JOIN pg_catalog.pg_stat_activity AS activity USING(pid)
		WHERE lock.locktype='advisory' AND NOT lock.granted AND activity.usename=$1 AND activity.datname=current_database())`
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err = monitor.QueryRow(readbackCtx, wait, scopeRegistrarLogin).Scan(&blocked)
		providerTestError(t, err, nil)
		if blocked {
			break
		}
		select {
		case <-ticker.C:
		case early := <-done:
			t.Fatalf("readback did not wait for the lifecycle lock: %v", early)
		case <-readbackCtx.Done():
			t.Fatal("readback did not reach the lifecycle lock")
		}
	}
	providerTestError(t, blocker.Commit(ctx), nil)
	select {
	case err := <-done:
		providerTestError(t, err, ErrDenied)
	case <-readbackCtx.Done():
		t.Fatal("readback did not finish after releasing the lifecycle lock")
	}
}
