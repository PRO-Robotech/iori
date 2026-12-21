// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const nativeReceiptFixtureGrantLifetime = 2 * time.Second

type nativeReceiptFixtureGrant struct {
	store.WALScope
	observedAt time.Time
}

type nativeReceiptFixtureWAL struct {
	issuanceFixtureWAL
	observer *pgx.Conn
	now      time.Time
	write    atomic.Pointer[nativeReceiptFixtureGrant]
	read     atomic.Pointer[nativeReceiptFixtureGrant]
	pod      atomic.Pointer[nativeReceiptFixtureGrant]
	outcome  atomic.Pointer[nativeReceiptFixtureGrant]
}

func (wal *nativeReceiptFixtureWAL) publication(contract store.DatabaseContract) *atomic.Pointer[nativeReceiptFixtureGrant] {
	switch contract {
	case store.ContractJobReceiptWrite:
		return &wal.write
	case store.ContractJobReceiptRead:
		return &wal.read
	case store.ContractJobPod:
		return &wal.pod
	case store.ContractJobOutcome:
		return &wal.outcome
	default:
		return nil
	}
}

func (wal *nativeReceiptFixtureWAL) publish(ctx context.Context, contract store.DatabaseContract) (store.WALScope, error) {
	published := wal.publication(contract)
	if published == nil {
		return store.WALScope{}, store.ErrWALAuthorityUnavailable
	}
	var observe func(context.Context, store.QueryRower) (uint32, uint32, error)
	switch contract {
	case store.ContractJobReceiptWrite:
		observe = store.ObserveJobReceiptWriteGrants
	case store.ContractJobReceiptRead:
		observe = store.ObserveJobReceiptReadGrants
	case store.ContractJobPod:
		observe = store.ObserveJobPodGrants
	case store.ContractJobOutcome:
		observe = store.ObserveJobOutcomeGrants
	}
	databaseOID, loginOID, err := observe(ctx, wal.observer)
	if err != nil {
		published.Store(nil)
		return store.WALScope{}, err
	}
	scope := store.WALScope{Contract: contract, DatabaseOID: databaseOID, LoginOID: loginOID}
	published.Store(&nativeReceiptFixtureGrant{WALScope: scope, observedAt: wal.now})
	return scope, nil
}

func (*nativeReceiptFixtureWAL) Open(context.Context, store.Primary) (store.WALApproval, error) {
	return store.WALApproval{}, store.ErrWALAuthorityUnavailable
}

func (*nativeReceiptFixtureWAL) Confirm(context.Context, store.WALApproval, store.WALBoundary) error {
	return store.ErrWALAuthorityUnavailable
}

func (wal *nativeReceiptFixtureWAL) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	if wal.publication(contract) == nil || databaseOID == 0 || loginOID == 0 {
		return nil
	}
	return nativeReceiptFixtureScopedWAL{wal: wal, scope: store.WALScope{Contract: contract, DatabaseOID: databaseOID, LoginOID: loginOID}}
}

type nativeReceiptFixtureScopedWAL struct {
	wal   *nativeReceiptFixtureWAL
	scope store.WALScope
}

func (a nativeReceiptFixtureScopedWAL) current() bool {
	published := a.wal.publication(a.scope.Contract).Load()
	return published != nil && published.WALScope == a.scope && a.wal.now.Before(published.observedAt.Add(nativeReceiptFixtureGrantLifetime))
}

func (a nativeReceiptFixtureScopedWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if !a.current() {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	approval, err := a.wal.issuanceFixtureWAL.Open(ctx, primary)
	approval.Scope = a.scope
	return approval, err
}

func (a nativeReceiptFixtureScopedWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if !a.current() || approval.Scope != a.scope {
		return store.ErrWALAuthorityUnavailable
	}
	return a.wal.issuanceFixtureWAL.Confirm(ctx, approval, boundary)
}

func checkNativeReceiptPublication(t *testing.T, admin, pool *pgxpool.Pool, wal *nativeReceiptFixtureWAL, contract store.DatabaseContract,
	operate func(context.Context) (Receipt, error), grantDirectRead, revokeDirectRead string) {
	t.Helper()
	ctx := t.Context()
	backendPID := func(t *testing.T) int32 {
		t.Helper()
		var pid int32
		if err := pool.QueryRow(t.Context(), `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	requireUnavailable := func(t *testing.T) {
		t.Helper()
		if got, err := operate(t.Context()); err != ErrUnavailable || got != (Receipt{}) {
			t.Fatalf("%s released a receipt without the current contract: %+v, %v", contract, got, err)
		}
	}
	published := wal.publication(contract)
	originalGrant := *published.Load()
	originalPID := backendPID(t)
	want, err := operate(ctx)
	if err != nil || want == (Receipt{}) {
		t.Fatalf("fresh publication did not confirm the receipt: %+v, %v", want, err)
	}
	republish := func(t *testing.T) {
		t.Helper()
		if scope, err := wal.publish(t.Context(), contract); err != nil || scope != originalGrant.WALScope {
			t.Fatalf("restored installation could not publish the original contract: %+v, %v", scope, err)
		}
		if got, err := operate(t.Context()); err != nil || got != want || backendPID(t) != originalPID {
			t.Fatalf("existing session did not recover the same receipt after publication: %+v, %v", got, err)
		}
	}
	t.Run("changed session search path", func(t *testing.T) {
		if _, err := pool.Exec(t.Context(), `SET search_path TO public`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Exec(t.Context(), `SET search_path TO `+receiptSearchPath); err != nil {
				t.Error(err)
				return
			}
			if got, err := operate(t.Context()); err != nil || got != want || backendPID(t) != originalPID {
				t.Fatalf("existing session did not recover after restoring search path: %+v, %v", got, err)
			}
		}()
		requireUnavailable(t)
	})
	t.Run("no publication", func(t *testing.T) {
		published.Store(nil)
		requireUnavailable(t)
		republish(t)
	})
	for _, scenario := range []struct {
		name  string
		alter func(*nativeReceiptFixtureGrant)
	}{
		{"stale publication", func(grant *nativeReceiptFixtureGrant) {
			grant.observedAt = grant.observedAt.Add(-nativeReceiptFixtureGrantLifetime)
		}},
		{"different database OID", func(grant *nativeReceiptFixtureGrant) { grant.DatabaseOID++ }},
		{"different login OID", func(grant *nativeReceiptFixtureGrant) { grant.LoginOID++ }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			changed := originalGrant
			scenario.alter(&changed)
			published.Store(&changed)
			requireUnavailable(t)
			republish(t)
		})
	}
	for _, scenario := range []struct{ name, drift, restore string }{
		{"direct table read grant", grantDirectRead, revokeDirectRead},
		{"extra settable role", `GRANT iori_job_issuance_runtime TO ` + contract.Login() + ` WITH INHERIT FALSE, SET TRUE`,
			`REVOKE iori_job_issuance_runtime FROM ` + contract.Login()},
		{"disabled receipt guard", `ALTER TABLE iori_job_issuance_native.receipts DISABLE TRIGGER guard_receipt`,
			`ALTER TABLE iori_job_issuance_native.receipts ENABLE ALWAYS TRIGGER guard_receipt`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := admin.Exec(t.Context(), scenario.drift); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := admin.Exec(t.Context(), scenario.restore); err != nil {
					t.Error(err)
					return
				}
				republish(t)
			}()
			if scope, err := wal.publish(t.Context(), contract); err == nil || scope != (store.WALScope{}) {
				t.Fatalf("restricted observer accepted catalog drift: %+v, %v", scope, err)
			}
			requireUnavailable(t)
		})
	}
}

type nativeJobReadDrift struct {
	name, apply, restore string
}

func checkNativeJobReadPublication[T any](t *testing.T, admin *pgxpool.Pool, wal *nativeReceiptFixtureWAL,
	contract store.DatabaseContract, read func(context.Context) (*T, error), drift ...nativeJobReadDrift) {
	t.Helper()
	ctx := t.Context()
	published := wal.publication(contract)
	originalGrant := *published.Load()
	backendPID := func(t *testing.T) int32 {
		t.Helper()
		var pid int32
		const query = `SELECT min(pid) FROM pg_catalog.pg_stat_activity
			WHERE usename = $1::pg_catalog.name AND datname = pg_catalog.current_database() HAVING count(*) = 1`
		if err := admin.QueryRow(t.Context(), query, contract.Login()).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	originalPID := backendPID(t)
	want, err := read(ctx)
	if err != nil || want == nil {
		t.Fatalf("fresh publication did not confirm %s: %v", contract, err)
	}
	requireUnavailable := func(t *testing.T) {
		t.Helper()
		if got, err := read(t.Context()); !errors.Is(err, jobledger.ErrUnavailable) || got != nil {
			t.Fatalf("%s returned data without its current publication: %+v, %v", contract, got, err)
		}
	}
	republish := func(t *testing.T) {
		t.Helper()
		if scope, err := wal.publish(t.Context(), contract); err != nil || scope != originalGrant.WALScope {
			t.Fatalf("restored installation could not publish the original contract: %+v, %v", scope, err)
		}
		if got, err := read(t.Context()); err != nil || !reflect.DeepEqual(got, want) || backendPID(t) != originalPID {
			t.Fatalf("existing reader session did not recover the same %s evidence: %+v, %v", contract, got, err)
		}
	}
	t.Run("no publication", func(t *testing.T) {
		published.Store(nil)
		requireUnavailable(t)
		republish(t)
	})
	for _, scenario := range []struct {
		name  string
		alter func(*nativeReceiptFixtureGrant)
	}{
		{"stale publication", func(grant *nativeReceiptFixtureGrant) {
			grant.observedAt = grant.observedAt.Add(-nativeReceiptFixtureGrantLifetime)
		}},
		{"different database OID", func(grant *nativeReceiptFixtureGrant) { grant.DatabaseOID++ }},
		{"different login OID", func(grant *nativeReceiptFixtureGrant) { grant.LoginOID++ }},
		{"different contract", func(grant *nativeReceiptFixtureGrant) {
			grant.Contract = store.ContractJobReceiptRead
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			changed := originalGrant
			scenario.alter(&changed)
			published.Store(&changed)
			requireUnavailable(t)
			republish(t)
		})
	}
	const anotherFunction = `iori_job_issuance_native.confirm_native_receipt(text,text,text,text,text,uuid,text,uuid,uuid,text)`
	drift = append(drift,
		nativeJobReadDrift{"extra settable role",
			`GRANT iori_job_issuance_runtime TO ` + contract.Login() + ` WITH INHERIT FALSE, SET TRUE`,
			`REVOKE iori_job_issuance_runtime FROM ` + contract.Login()},
		nativeJobReadDrift{"extra routine execute grant",
			`GRANT EXECUTE ON FUNCTION ` + anotherFunction + ` TO ` + contract.Login(),
			`REVOKE EXECUTE ON FUNCTION ` + anotherFunction + ` FROM ` + contract.Login()},
	)
	for _, scenario := range drift {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := admin.Exec(t.Context(), scenario.apply); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := admin.Exec(t.Context(), scenario.restore); err != nil {
					t.Error(err)
					return
				}
				republish(t)
			}()
			if scope, err := wal.publish(t.Context(), contract); err == nil || scope != (store.WALScope{}) {
				t.Fatalf("restricted observer accepted catalog drift: %+v, %v", scope, err)
			}
			requireUnavailable(t)
		})
	}
}

func publishNativeJobReadFixture(t *testing.T, admin *pgxpool.Pool, wal *nativeReceiptFixtureWAL, contract store.DatabaseContract) {
	t.Helper()
	want := store.WALScope{Contract: contract}
	const query = `SELECT db.oid, login.oid FROM pg_catalog.pg_database AS db, pg_catalog.pg_roles AS login
		WHERE db.datname = pg_catalog.current_database() AND login.rolname = $1::pg_catalog.name`
	if err := admin.QueryRow(t.Context(), query, contract.Login()).Scan(&want.DatabaseOID, &want.LoginOID); err != nil {
		t.Fatal(err)
	}
	if scope, err := wal.publish(t.Context(), contract); err != nil || scope != want {
		t.Fatalf("restricted observer could not publish %s: %+v, %v", contract, scope, err)
	}
}
