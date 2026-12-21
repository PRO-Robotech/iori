// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testpostgres

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// ProvisionWorkloadPlanLogin gives an isolated fixture the controller's fixed
// login. Call it before opening the fixture's writer pools.
func ProvisionWorkloadPlanLogin(t testing.TB, admin *pgxpool.Pool) string {
	t.Helper()
	login := store.ContractWorkloadPlan.Login()
	LockLogin(t, admin.Config().ConnConfig, login)
	if _, err := admin.Exec(t.Context(), `DO $group$
	BEGIN
		PERFORM pg_catalog.pg_advisory_xact_lock(20261205075400);
		IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_workload_plan_runtime') THEN
			CREATE ROLE iori_workload_plan_runtime NOLOGIN;
		END IF;
	END
	$group$`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), "CREATE ROLE "+login+" LOGIN IN ROLE iori_workload_plan_runtime"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	})
	return login
}

// WorkloadPlanPublication lets a SQL fixture publish the real catalog
// observation without depending on a replicated PostgreSQL server.
type WorkloadPlanPublication struct {
	WAL   store.WALAuthority
	grant atomic.Pointer[store.WALScope]
}

func (p *WorkloadPlanPublication) Refresh(ctx context.Context, observer store.QueryRower) error {
	database, login, err := store.ObserveWorkloadPlanGrants(ctx, observer)
	if err != nil {
		p.grant.Store(nil)
		return err
	}
	p.grant.Store(&store.WALScope{Contract: store.ContractWorkloadPlan, DatabaseOID: database, LoginOID: login})
	return nil
}

func (p *WorkloadPlanPublication) ForDatabaseContract(contract store.DatabaseContract, database, login uint32) store.WALAuthority {
	return workloadPlanScope{publication: p, scope: store.WALScope{Contract: contract, DatabaseOID: database, LoginOID: login}}
}

func (*WorkloadPlanPublication) Open(context.Context, store.Primary) (store.WALApproval, error) {
	return store.WALApproval{}, store.ErrWALAuthorityUnavailable
}

func (*WorkloadPlanPublication) Confirm(context.Context, store.WALApproval, store.WALBoundary) error {
	return store.ErrWALAuthorityUnavailable
}

type workloadPlanScope struct {
	publication *WorkloadPlanPublication
	scope       store.WALScope
}

func (p workloadPlanScope) admitted() bool {
	grant := p.publication.grant.Load()
	return grant != nil && *grant == p.scope
}

func (p workloadPlanScope) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if !p.admitted() {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	return p.publication.WAL.Open(ctx, primary)
}

func (p workloadPlanScope) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if !p.admitted() {
		return store.ErrWALAuthorityUnavailable
	}
	return p.publication.WAL.Confirm(ctx, approval, boundary)
}
