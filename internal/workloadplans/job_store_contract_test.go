// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestKindJobPlanContractsPostgres(t *testing.T) {
	admin, config, _ := jobPlanStoreFixture(t)
	const observerLogin = "iori_approved_job_plan_observer"
	const planLogin = "iori_job_plan"
	execFixtureSQL(t, admin, "CREATE ROLE "+planLogin+" LOGIN IN ROLE iori_job_plan_runtime")
	execFixtureSQL(t, admin, "CREATE ROLE "+observerLogin+" LOGIN")
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+observerLogin+", "+planLogin); err != nil {
			t.Error(err)
		}
	})
	observerConfig := config.ConnConfig.Copy()
	observerConfig.User = observerLogin
	observer, err := pgx.ConnectConfig(t.Context(), observerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observer.Close(context.Background()) })
	var canAccessSchema bool
	err = observer.QueryRow(t.Context(), `SELECT pg_catalog.has_schema_privilege(session_user, 'iori_job_plan', 'USAGE')`).Scan(&canAccessSchema)
	if err != nil || canAccessSchema {
		t.Fatalf("unexpected Job plan access for the observer: usage=%t, err=%v", canAccessSchema, err)
	}

	config.ConnConfig.User = planLogin
	config.MaxConns = 1
	controller := &jobPlanTestController{}
	// The isolated fixture uses a Unix socket and a separate database. The
	// public Kind entry point requires the installed database and mTLS.
	plans, err := openContractJobPostgresStore(t.Context(), config, controller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plans.Close)
	if controller.opens != 0 {
		t.Fatal("opening the Job plan pool requested WAL approval")
	}
	if unscoped, err := openContractJobPostgresStore(t.Context(), config, &planFixtureAuthority{}); !errors.Is(err, jobledger.ErrUnavailable) || unscoped != nil {
		t.Fatalf("admitted a WAL authority without Job plan scopes: %v", err)
	}
	backendPID := func() uint32 {
		t.Helper()
		conn, err := plans.pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		return conn.Conn().PgConn().PID()
	}
	startPID := backendPID()

	var expectedDatabase, expectedLogin uint32
	err = admin.QueryRow(t.Context(), `SELECT db.oid, login.oid
		FROM pg_catalog.pg_database AS db CROSS JOIN pg_catalog.pg_roles AS login
		WHERE db.datname = pg_catalog.current_database() AND login.rolname = $1`, planLogin).Scan(&expectedDatabase, &expectedLogin)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(allowed bool) {
		t.Helper()
		database, login, err := store.ObserveJobPlanGrants(t.Context(), observer)
		controller.grant = store.WALScope{}
		if !allowed {
			if err == nil || database != 0 || login != 0 {
				t.Fatalf("unsafe schema published a Job plan contract db=%d login=%d err=%v", database, login, err)
			}
			return
		}
		if err != nil || database != expectedDatabase || login != expectedLogin {
			t.Fatalf("incorrect Job plan observation db=%d login=%d err=%v", database, login, err)
		}
		controller.grant = store.WALScope{Contract: store.ContractJobPlan, DatabaseOID: database, LoginOID: login}
	}

	plan := jobPlanFixture(t, "controller-plan")
	migration := jobPlanFixture(t, "controller-migration")
	target := JobMigrationApprovalTarget{Selection: migration.Selection, DefinitionDigest: migration.DefinitionDigest}
	permit := signJobMigrationTestApproval(t, jobMigrationApprovalFixture(migration, time.Now().UTC().Truncate(time.Second).Add(time.Minute)))
	deny := func() {
		t.Helper()
		opens, confirms := controller.opens, controller.confirms
		if got, err := plans.FindApprovedJobPlan(t.Context(), plan.Selection); !errors.Is(err, jobledger.ErrUnavailable) || got != nil {
			t.Fatalf("read returned a plan or authoritative absence without the contract: %v", err)
		}
		if got, err := plans.PutApprovedJobPlan(t.Context(), plan); !errors.Is(err, jobledger.ErrUnavailable) || len(got.Plan.PodTemplate) != 0 {
			t.Fatalf("write returned a plan without the contract: %v", err)
		}
		if got, err := plans.ReadJobMigrationApproval(t.Context(), target); !errors.Is(err, jobledger.ErrUnavailable) || len(got.Receipt) != 0 {
			t.Fatalf("read returned a migration permit or authoritative absence without the contract: %v", err)
		}
		if err := plans.PutJobMigrationApproval(t.Context(), target, permit); !errors.Is(err, jobledger.ErrUnavailable) {
			t.Fatalf("write returned success without the migration permit contract: %v", err)
		}
		if controller.opens != opens+4 || controller.confirms != confirms {
			t.Fatal("a transaction bypassed the denied contract")
		}
	}
	deny()
	publish(true)
	if got, err := plans.FindApprovedJobPlan(t.Context(), plan.Selection); err != nil || got != nil {
		t.Fatalf("denied plan write was visible or read unavailable after publication: %v", err)
	}
	if got, err := plans.ReadJobMigrationApproval(t.Context(), target); !errors.Is(err, ErrJobMigrationApprovalNotFound) || len(got.Receipt) != 0 {
		t.Fatalf("denied migration write was visible or read unavailable after publication: %v", err)
	}
	initial, err := plans.PutApprovedJobPlan(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := plans.PutJobMigrationApproval(t.Context(), target, permit); err != nil {
		t.Fatal(err)
	}
	if controller.confirms != 4 {
		t.Fatal("successful operations did not all confirm WAL")
	}
	for _, change := range []struct{ introduce, restore string }{
		{`ALTER TABLE iori_job_plan.approved_plans DISABLE TRIGGER guard_approval`,
			`ALTER TABLE iori_job_plan.approved_plans ENABLE ALWAYS TRIGGER guard_approval`},
		{`ALTER TABLE iori_job_plan.approved_plans DISABLE TRIGGER guard_migration_approval`,
			`ALTER TABLE iori_job_plan.approved_plans ENABLE ALWAYS TRIGGER guard_migration_approval`},
		{`ALTER TABLE iori_job_plan.migration_approvals DISABLE TRIGGER guard_migration_approval`,
			`ALTER TABLE iori_job_plan.migration_approvals ENABLE ALWAYS TRIGGER guard_migration_approval`},
		{`GRANT UPDATE (definition_digest) ON iori_job_plan.approved_plans TO iori_job_plan_runtime`,
			`REVOKE UPDATE (definition_digest) ON iori_job_plan.approved_plans FROM iori_job_plan_runtime`},
		{`GRANT UPDATE (receipt) ON iori_job_plan.migration_approvals TO iori_job_plan_runtime`,
			`REVOKE UPDATE (receipt) ON iori_job_plan.migration_approvals FROM iori_job_plan_runtime`},
	} {
		execFixtureSQL(t, admin, change.introduce)
		publish(false)
		deny()
		execFixtureSQL(t, admin, change.restore)
		publish(true)
		before := controller.confirms
		got, err := plans.FindApprovedJobPlan(t.Context(), plan.Selection)
		assertJobPlan(t, got, err, initial)
		approval, err := plans.ReadJobMigrationApproval(t.Context(), target)
		if err != nil || !bytes.Equal(approval.Receipt, permit.Receipt) || controller.confirms != before+2 || backendPID() != startPID {
			t.Fatalf("restored contract did not recover both reads on the existing backend: %v", err)
		}
	}

	conn, err := plans.pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(t.Context(), "SET synchronous_commit = off")
	conn.Release()
	if err != nil {
		t.Fatal(err)
	}
	before := controller.opens
	if got, err := plans.FindApprovedJobPlan(t.Context(), plan.Selection); !errors.Is(err, jobledger.ErrUnavailable) || got != nil || controller.opens != before {
		t.Fatalf("an unsafe pooled session reached the controller: %v", err)
	}
	if _, err := plans.pool.Exec(t.Context(), "SET synchronous_commit = on"); err != nil {
		t.Fatal(err)
	}
	got, err := plans.FindApprovedJobPlan(t.Context(), plan.Selection)
	assertJobPlan(t, got, err, initial)
}

type jobPlanTestController struct {
	grant           store.WALScope
	opens, confirms int
}

func (*jobPlanTestController) Open(context.Context, store.Primary) (store.WALApproval, error) {
	return store.WALApproval{}, errors.New("unexpected unscoped WAL open")
}

func (*jobPlanTestController) Confirm(context.Context, store.WALApproval, store.WALBoundary) error {
	return errors.New("unexpected unscoped WAL confirmation")
}

func (c *jobPlanTestController) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	return jobPlanTestContract{c, store.WALScope{Contract: contract, DatabaseOID: databaseOID, LoginOID: loginOID}}
}

type jobPlanTestContract struct {
	controller *jobPlanTestController
	scope      store.WALScope
}

func (c jobPlanTestContract) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	c.controller.opens++
	if c.scope != c.controller.grant {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	return store.WALApproval{Scope: c.scope, Generation: 1, Primary: primary, Standby: "job-plan-test-standby"}, nil
}

func (c jobPlanTestContract) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	c.controller.confirms++
	if approval.Scope != c.scope || c.scope != c.controller.grant || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return store.ErrWALAuthorityUnavailable
	}
	return nil
}
