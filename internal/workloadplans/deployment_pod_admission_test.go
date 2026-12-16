// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDeploymentPodAdmissionPostgres(t *testing.T) {
	ctx := t.Context()
	admin, writerConfig := planStoreFixture(t)
	authority := &planFixtureAuthority{}
	writer, err := OpenPostgresStore(ctx, writerConfig, authority)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)

	const readerLogin = "iori_workload_plan_fixture_reader"
	// The fence tests use the production login name in the same cluster.
	// Give this fixture its own login while applying the identical grants.
	execFixtureSQL(t, admin, "CREATE ROLE "+readerLogin+" LOGIN NOINHERIT")
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP OWNED BY "+readerLogin+"; DROP ROLE "+readerLogin, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Error(err)
		}
	})
	contract, err := os.ReadFile("../../deploy/postgresql/20261205075400_workload_plans.sql")
	if err != nil {
		t.Fatal(err)
	}
	execFixtureSQL(t, admin, strings.ReplaceAll(string(contract), deploymentPodAdmissionReaderLogin, readerLogin), pgx.QueryExecModeSimpleProtocol)
	execFixtureSQL(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO "+readerLogin)
	readerConfig := writerConfig.Copy()
	readerConfig.ConnConfig.User = readerLogin
	openReaderPool := func() (*pgxpool.Pool, error) {
		return openPlanPool(ctx, readerConfig, func(ctx context.Context, conn *pgx.Conn) error {
			return checkDeploymentPodAdmissionReader(ctx, conn, readerLogin)
		})
	}
	pool, err := openReaderPool()
	if err != nil {
		t.Fatal(err)
	}
	reader := &PostgresDeploymentPodAdmissionReader{pool: pool, authority: authority}
	t.Cleanup(reader.Close)
	if got, err := OpenPostgresDeploymentPodAdmissionReader(ctx, writerConfig, authority); got != nil || !errors.Is(err, errPlanStore) {
		if got != nil {
			got.Close()
		}
		t.Fatalf("opened a receipt reader using the writer login: %v", err)
	}
	approval := planFixture("frontend", "receipt-profile")
	if _, err := writer.PutApprovedWorkloadPlan(ctx, approval); err != nil {
		t.Fatal(err)
	}
	second := planFixture("backend", "another-receipt-profile")
	if _, err := writer.PutApprovedWorkloadPlan(ctx, second); err != nil {
		t.Fatal(err)
	}
	record := DeploymentPodAdmission{Selection: approval.Selection, ClusterID: "cluster-a", PodUID: "pod-a-uid", Data: []byte{1, 2, 0, 3}}
	find := func(t *testing.T, value DeploymentPodAdmission) *DeploymentPodAdmission {
		t.Helper()
		got, err := reader.FindDeploymentPodAdmission(t.Context(), value.Selection.InstallationID, value.ClusterID, value.PodUID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	assertSaved := func(t *testing.T, expected DeploymentPodAdmission) {
		t.Helper()
		got := find(t, expected)
		if got == nil || got.Selection != expected.Selection || got.ClusterID != expected.ClusterID || got.PodUID != expected.PodUID || !bytes.Equal(got.Data, expected.Data) {
			t.Fatalf("unexpected receipt: %+v", got)
		}
		witness, err := reader.ReadDeploymentPodWitness(t.Context(), expected.Selection.InstallationID, expected.ClusterID, expected.PodUID)
		if err != nil || !bytes.Equal(witness, expected.Data) {
			t.Fatalf("unexpected signed witness: %v", err)
		}
	}

	t.Run("exact_approval_replay_and_immutable_conflict", func(t *testing.T) {
		approved, err := reader.FindApprovedWorkloadPlan(t.Context(), record.Selection)
		if err != nil || approved == nil || approved.Selection != record.Selection || len(approved.Data) == 0 {
			t.Fatalf("reader could not read the exact approval: %v", err)
		}
		before := authority.confirms.Load()
		if find(t, record) != nil || authority.confirms.Load() != before+1 {
			t.Fatal("receipt absence was not WAL confirmed")
		}
		for range 2 {
			before = authority.confirms.Load()
			if err := writer.RecordDeploymentPodAdmission(t.Context(), record); err != nil || authority.confirms.Load() != before+1 {
				t.Fatalf("receipt write or replay was not WAL confirmed: %v", err)
			}
		}
		changedPlan, changedData := record, record
		changedPlan.Selection = second.Selection
		changedData.Data = []byte("different")
		for _, conflict := range []DeploymentPodAdmission{changedPlan, changedData} {
			before = authority.confirms.Load()
			if err := writer.RecordDeploymentPodAdmission(t.Context(), conflict); !errors.Is(err, ErrDeploymentPodAdmissionConflict) || authority.confirms.Load() != before+1 {
				t.Fatalf("conflict was not WAL confirmed: %v", err)
			}
		}
		assertSaved(t, record)
	})

	t.Run("foreign_scope_or_unapproved_cluster", func(t *testing.T) {
		foreignInstallation, foreignCluster, foreignPod := record, record, record
		foreignInstallation.Selection.InstallationID = "other-install"
		foreignCluster.ClusterID = "other-cluster"
		foreignPod.PodUID = "pod-b-uid"
		for _, foreignRead := range []DeploymentPodAdmission{foreignInstallation, foreignCluster, foreignPod} {
			if find(t, foreignRead) != nil {
				t.Fatal("different receipt key matched")
			}
		}
		foreignProfile, foreignEnvironment := foreignPod, foreignPod
		foreignProfile.Selection.ProfileID = "other-profile"
		foreignEnvironment.Selection.Scope.Address.EnvironmentID = "ien-00000000000000022"
		for _, unapproved := range []DeploymentPodAdmission{foreignInstallation, foreignCluster, foreignProfile, foreignEnvironment} {
			if err := writer.RecordDeploymentPodAdmission(t.Context(), unapproved); !errors.Is(err, errPlanStore) {
				t.Fatalf("recorded an unapproved receipt: %v", err)
			}
			if find(t, unapproved) != nil {
				t.Fatal("unapproved receipt became visible")
			}
		}
		for _, data := range [][]byte{nil, make([]byte, maxDeploymentPodAdmissionBytes+1)} {
			invalid := foreignPod
			invalid.Data = data
			if err := writer.RecordDeploymentPodAdmission(t.Context(), invalid); !errors.Is(err, errPlanStore) {
				t.Fatalf("recorded invalid data of length %d: %v", len(data), err)
			}
		}
		// Exercise the FK through the append-only runtime role as well.
		_, err := writer.pool.Exec(t.Context(), `INSERT INTO iori_workload_plan.deployment_pod_admissions (`+planKey+`, profile_id, cluster_id, pod_uid, data)
			SELECT `+planKey+`, 'unknown-profile', cluster_id, 'direct-pod', data
			FROM iori_workload_plan.deployment_pod_admissions WHERE pod_uid = $1`, record.PodUID)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
			t.Fatalf("direct insert bypassed the exact plan foreign key: %v", err)
		}
	})

	t.Run("recover_after_uncertain_wal_confirmation", func(t *testing.T) {
		uncertain := record
		uncertain.PodUID = "pending-pod"
		authority.rejectConfirmation.Store(true)
		t.Cleanup(func() { authority.rejectConfirmation.Store(false) })
		if err := writer.RecordDeploymentPodAdmission(t.Context(), uncertain); !errors.Is(err, errPlanStore) {
			t.Fatalf("unconfirmed write returned success: %v", err)
		}
		for _, pod := range []string{uncertain.PodUID, "missing-pod"} {
			if got, err := reader.FindDeploymentPodAdmission(t.Context(), record.Selection.InstallationID, record.ClusterID, pod); got != nil || !errors.Is(err, errPlanStore) {
				t.Fatalf("unconfirmed receipt or absence returned success: %v", err)
			}
		}
		authority.rejectConfirmation.Store(false)
		assertSaved(t, uncertain)
		if err := writer.RecordDeploymentPodAdmission(t.Context(), uncertain); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("postgres_reader_and_writer_privileges", func(t *testing.T) {
		for _, table := range []string{"approved_plans", "deployment_pod_admissions"} {
			relation := "iori_workload_plan." + table
			for _, statement := range []string{"INSERT INTO " + relation + " DEFAULT VALUES", "UPDATE " + relation + " SET data = data", "DELETE FROM " + relation} {
				_, err := pool.Exec(t.Context(), statement)
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
					t.Fatalf("reader admitted %q: %v", statement, err)
				}
			}
			execFixtureSQL(t, admin, "GRANT INSERT (data), UPDATE (data) ON "+relation+" TO "+readerLogin)
			if got, err := openReaderPool(); got != nil || !errors.Is(err, errPlanStore) {
				if got != nil {
					got.Close()
				}
				t.Fatalf("reader admitted write privileges on %s: %v", table, err)
			}
			execFixtureSQL(t, admin, "REVOKE INSERT (data), UPDATE (data) ON "+relation+" FROM "+readerLogin)
		}
		const receipt = "iori_workload_plan.deployment_pod_admissions"
		if _, err := writer.pool.Exec(t.Context(), "UPDATE "+receipt+" SET data = data"); err == nil {
			t.Fatal("receipt writer could mutate an existing row")
		}
		execFixtureSQL(t, admin, "GRANT UPDATE (data) ON "+receipt+" TO iori_workload_plan_runtime")
		if got, err := OpenPostgresStore(t.Context(), writerConfig, authority); got != nil || !errors.Is(err, errPlanStore) {
			if got != nil {
				got.Close()
			}
			t.Fatalf("writer admitted UPDATE privilege on a receipt: %v", err)
		}
		execFixtureSQL(t, admin, "REVOKE UPDATE (data) ON "+receipt+" FROM iori_workload_plan_runtime")
	})
}
