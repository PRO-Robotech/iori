// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

type planReaderAuthority struct {
	*planFixtureAuthority
	database, login uint32
}

func (a *planReaderAuthority) ForDatabaseContract(contract store.DatabaseContract, database, login uint32) store.WALAuthority {
	if contract != store.ContractDeploymentAdmission || a.database != database || a.login != login {
		return nil
	}
	return a.planFixtureAuthority
}

func TestDeploymentPodAdmissionPostgres(t *testing.T) {
	ctx := t.Context()
	admin, writerConfig := planStoreFixture(t)
	authority := &planFixtureAuthority{}
	publication := &testpostgres.WorkloadPlanPublication{WAL: authority}
	writerConfig.MaxConns = 1
	writer, err := OpenPostgresStore(ctx, writerConfig, publication)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)

	probe := planFixture("frontend", "receipt-profile")
	unpublished := DeploymentPodAdmission{Selection: probe.Selection, ClusterID: "cluster-a", PodUID: "no-publication", Data: []byte("receipt")}
	if got, err := writer.FindApprovedWorkloadPlan(ctx, probe.Selection); got != nil || !errors.Is(err, errPlanStore) {
		t.Fatalf("missing publication authorized a plan read: %v", err)
	}
	if _, err := writer.PutApprovedWorkloadPlan(ctx, probe); !errors.Is(err, errPlanStore) {
		t.Fatalf("missing publication authorized a plan write: %v", err)
	}
	if got, err := writer.FindDeploymentPodAdmission(ctx, probe.Selection.InstallationID, unpublished.ClusterID, unpublished.PodUID); got != nil || !errors.Is(err, errPlanStore) {
		t.Fatalf("missing publication authorized an admission receipt read: %v", err)
	}
	if err := writer.RecordDeploymentPodAdmission(ctx, unpublished); !errors.Is(err, errPlanStore) {
		t.Fatalf("missing publication authorized an admission receipt write: %v", err)
	}
	if err := publication.Refresh(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if got, err := writer.FindApprovedWorkloadPlan(ctx, probe.Selection); got != nil || err != nil {
		t.Fatalf("refused write changed the journal or publication did not restore reads: %v", err)
	}

	const readerLogin = deploymentPodAdmissionReaderLogin
	testpostgres.LockLogin(t, admin.Config().ConnConfig, readerLogin)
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
	execFixtureSQL(t, admin, string(contract), pgx.QueryExecModeSimpleProtocol)
	execFixtureSQL(t, admin, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO "+readerLogin)
	readerConfig := writerConfig.Copy()
	readerConfig.ConnConfig.User = readerLogin
	readerConfig.MaxConns = 1
	grants := &planReaderAuthority{planFixtureAuthority: authority}
	refresh := func(t *testing.T, allowed bool) {
		t.Helper()
		database, login, err := store.ObserveDeploymentAdmissionGrants(t.Context(), admin)
		if allowed != (err == nil && database != 0 && login != 0) || (!allowed && (database != 0 || login != 0 || err == nil)) {
			t.Fatalf("invalid plan reader observation db=%d login=%d err=%v, want enabled=%t", database, login, err, allowed)
		}
		grants.database, grants.login = database, login
	}
	refresh(t, true)
	reader, err := OpenPostgresDeploymentPodAdmissionReader(ctx, readerConfig, grants)
	if err != nil {
		t.Fatal(err)
	}
	pool := reader.pool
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

	t.Run("scoped_candidate_pages", func(t *testing.T) {
		testDeploymentCandidatePages(t, writer, reader, authority)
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
			refresh(t, false)
			if got, err := reader.FindDeploymentPodAdmission(t.Context(), record.Selection.InstallationID, record.ClusterID, record.PodUID); got != nil || !errors.Is(err, errPlanStore) {
				t.Fatalf("reader admitted write privileges on %s: %v", table, err)
			}
			execFixtureSQL(t, admin, "REVOKE INSERT (data), UPDATE (data) ON "+relation+" FROM "+readerLogin)
			refresh(t, true)
			if _, err := reader.FindDeploymentPodAdmission(t.Context(), record.Selection.InstallationID, record.ClusterID, record.PodUID); err != nil {
				t.Fatalf("recovered reader unavailable for %s: %v", table, err)
			}
		}
		const receipt = "iori_workload_plan.deployment_pod_admissions"
		backend := func() uint32 {
			t.Helper()
			conn, err := writer.pool.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Release()
			return conn.Conn().PgConn().PID()
		}
		originalBackend := backend()
		if _, err := writer.pool.Exec(t.Context(), "UPDATE "+receipt+" SET data = data"); err == nil {
			t.Fatal("receipt writer could mutate an existing row")
		}
		execFixtureSQL(t, admin, "GRANT UPDATE (data) ON "+receipt+" TO iori_workload_plan_runtime")
		if err := publication.Refresh(t.Context(), admin); err == nil {
			t.Fatal("controller published a contract with receipt UPDATE privileges")
		}
		if got, err := writer.FindDeploymentPodAdmission(t.Context(), record.Selection.InstallationID, record.ClusterID, record.PodUID); got != nil || !errors.Is(err, errPlanStore) {
			t.Fatalf("pooled writer exposed a receipt during grant drift: %v", err)
		}
		if err := writer.RecordDeploymentPodAdmission(t.Context(), record); !errors.Is(err, errPlanStore) {
			t.Fatalf("write replay succeeded during receipt grant drift: %v", err)
		}
		execFixtureSQL(t, admin, "REVOKE UPDATE (data) ON "+receipt+" FROM iori_workload_plan_runtime")
		if err := publication.Refresh(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		recovered, err := writer.FindDeploymentPodAdmission(t.Context(), record.Selection.InstallationID, record.ClusterID, record.PodUID)
		if err != nil || recovered == nil || !bytes.Equal(recovered.Data, record.Data) || backend() != originalBackend {
			t.Fatalf("restored writer did not recover the existing receipt: %v", err)
		}
	})
}

func testDeploymentCandidatePages(t *testing.T, writer *PostgresStore, reader *PostgresDeploymentPodAdmissionReader, authority *planFixtureAuthority) {
	t.Helper()
	const cluster = "cluster-a"
	base := planFixture("database-peer", "candidate-profile")
	selection := base.Selection
	address := selection.Scope.Address
	earlierAccount, earlierProject, earlierApplication := address, address, address
	earlierAccount.AccountID = "Account"
	earlierProject.ProjectID = "Project"
	earlierApplication.ApplicationID = "iap-00000000000000010"
	addresses := []store.Address{earlierAccount, earlierProject, earlierApplication}
	for i := range 33 {
		next := address
		next.EnvironmentID = fmt.Sprintf("ien-%017d", i+1)
		addresses = append(addresses, next)
	}

	admit := func(plan effectreadback.ApprovedWorkloadPlan, clusterID, podUID string) DeploymentPodAdmission {
		t.Helper()
		if _, err := writer.PutApprovedWorkloadPlan(t.Context(), plan); err != nil {
			t.Fatalf("approve plan for %s: %v", podUID, err)
		}
		record := DeploymentPodAdmission{Selection: plan.Selection, ClusterID: clusterID, PodUID: podUID, Data: []byte("witness-" + podUID)}
		if err := writer.RecordDeploymentPodAdmission(t.Context(), record); err != nil {
			t.Fatalf("admit %s: %v", podUID, err)
		}
		return record
	}
	want := make([]DeploymentPodAdmission, len(addresses))
	for i := len(addresses) - 1; i >= 0; i-- {
		plan := base
		plan.Selection.Scope.Address = addresses[i]
		want[i] = admit(plan, cluster, fmt.Sprintf("pod-%02d", i))
	}

	// Add competing witnesses at the page boundary. The latest assignment has
	// lower revision numbers than its predecessor. Among that assignment's
	// latest revision, the smaller Pod UID wins independently of insert order.
	tieAddress := addresses[31]
	olderAssignment, olderRevision, latest := base, base, base
	olderAssignment.Selection.Scope.Address = tieAddress
	olderAssignment.Selection.Scope.SpecRevision = 99
	admit(olderAssignment, cluster, "pod-older-assignment")
	olderRevision.Selection.Scope.Address = tieAddress
	olderRevision.Selection.Scope.AssignmentGeneration = 1<<53 + 1
	olderRevision.Selection.Scope.SpecRevision = 1
	admit(olderRevision, cluster, "pod-older-revision")
	latest.Selection.Scope = olderRevision.Selection.Scope
	latest.Selection.Scope.SpecRevision++
	want[31] = admit(latest, cluster, "pod-tie-a")
	admit(latest, cluster, "pod-tie-z")
	approvedOnly := latest
	approvedOnly.Selection.Scope.SpecRevision++
	if _, err := writer.PutApprovedWorkloadPlan(t.Context(), approvedOnly); err != nil {
		t.Fatal(err)
	}

	// Each foreign scope has a later generation at the same address. The
	// foreign installation and cluster may even use the same Pod UID.
	foreign := latest
	foreign.Selection.Scope.AssignmentGeneration++
	foreignInstallation, foreignCluster, foreignTarget, foreignComponent, foreignProfile := foreign, foreign, foreign, foreign, foreign
	foreignInstallation.Selection.InstallationID = "another-installation"
	foreignCluster.Data = bytes.Replace(foreignCluster.Data, []byte(`"cluster-a"`), []byte(`"cluster-b"`), 1)
	foreignTarget.Selection.Target.TargetID = "another-target"
	foreignComponent.Selection.ComponentID = "another-component"
	foreignProfile.Selection.ProfileID = "another-profile"
	foreignProfile.Selection.Scope.AssignmentGeneration++
	foreignProfile.Data = planFixture(selection.ComponentID, foreignProfile.Selection.ProfileID).Data
	isolated := []DeploymentPodAdmission{
		admit(foreignInstallation, cluster, "pod-tie-a"),
		admit(foreignCluster, "cluster-b", "pod-tie-a"),
		admit(foreignTarget, cluster, "pod-other-target"),
		admit(foreignComponent, cluster, "pod-other-component"),
		admit(foreignProfile, cluster, "pod-other-profile"),
	}

	equal := func(a, b DeploymentPodAdmission) bool {
		return a.Selection == b.Selection && a.ClusterID == b.ClusterID && a.PodUID == b.PodUID && bytes.Equal(a.Data, b.Data)
	}
	list := func(query effectreadback.WorkloadProfileQuery, clusterID string, after store.Address) ([]DeploymentPodAdmission, error) {
		return reader.ListAdmittedDeploymentCandidates(t.Context(), query.InstallationID, clusterID, query.Target.TargetID, query.ComponentID, query.ProfileID, after)
	}
	find := func(query effectreadback.WorkloadProfileQuery, clusterID string, address store.Address) (*DeploymentPodAdmission, error) {
		return reader.FindAdmittedDeploymentCandidate(t.Context(), query.InstallationID, clusterID, query.Target.TargetID, query.ComponentID, query.ProfileID, address)
	}
	checkPage := func(query effectreadback.WorkloadProfileQuery, clusterID string, after store.Address, expected []DeploymentPodAdmission) {
		t.Helper()
		before := authority.confirms.Load()
		got, err := list(query, clusterID, after)
		if err != nil || authority.confirms.Load() != before+1 {
			t.Fatalf("page after %+v was not WAL confirmed: %v", after, err)
		}
		if len(got) != len(expected) {
			t.Fatalf("page after %+v has %d candidates, want %d", after, len(got), len(expected))
		}
		for i, candidate := range got {
			if !equal(candidate, expected[i]) {
				t.Fatalf("candidate %d: got %s at %+v, want %s at %+v", i, candidate.PodUID, candidate.Selection.Scope.Address, expected[i].PodUID, expected[i].Selection.Scope.Address)
			}
		}
	}
	checkFind := func(query effectreadback.WorkloadProfileQuery, clusterID string, address store.Address, expected *DeploymentPodAdmission) {
		t.Helper()
		before := authority.confirms.Load()
		got, err := find(query, clusterID, address)
		if err != nil || authority.confirms.Load() != before+1 ||
			(expected == nil && got != nil) || (expected != nil && (got == nil || !equal(*got, *expected))) {
			t.Fatalf("wrong candidate or missing WAL confirmation at %+v: got %+v, want %+v, error %v", address, got, expected, err)
		}
	}

	lastAddress := addresses[len(addresses)-1]
	checkPage(selection, cluster, store.Address{}, want[:32])
	checkPage(selection, cluster, tieAddress, want[32:])
	checkPage(selection, cluster, lastAddress, nil)
	checkFind(selection, cluster, tieAddress, &want[31])
	missing := address
	missing.EnvironmentID = "ien-00000000000000099"
	checkFind(selection, cluster, missing, nil)
	for _, candidate := range isolated {
		checkPage(candidate.Selection, candidate.ClusterID, store.Address{}, []DeploymentPodAdmission{candidate})
		checkFind(candidate.Selection, candidate.ClusterID, tieAddress, &candidate)
	}

	badAddress := store.Address{AccountID: address.AccountID}
	if got, err := list(selection, cluster, badAddress); got != nil || !errors.Is(err, errPlanStore) {
		t.Fatalf("partial cursor returned a page: %v", err)
	}
	if got, err := find(selection, cluster, store.Address{}); got != nil || !errors.Is(err, errPlanStore) {
		t.Fatalf("empty point lookup returned a candidate: %v", err)
	}
	badSelection := selection
	badSelection.ProfileID = ""
	if got, err := list(badSelection, cluster, store.Address{}); got != nil || !errors.Is(err, errPlanStore) {
		t.Fatalf("unscoped profile returned a page: %v", err)
	}

	authority.rejectConfirmation.Store(true)
	t.Cleanup(func() { authority.rejectConfirmation.Store(false) })
	for _, cursor := range []store.Address{{}, lastAddress} {
		if got, err := list(selection, cluster, cursor); got != nil || !errors.Is(err, errPlanStore) {
			t.Fatalf("unconfirmed page or absence returned success: %v", err)
		}
	}
	for _, address := range []store.Address{tieAddress, missing} {
		if got, err := find(selection, cluster, address); got != nil || !errors.Is(err, errPlanStore) {
			t.Fatalf("unconfirmed candidate or absence returned success: %v", err)
		}
	}
}
