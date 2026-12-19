// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWorkloadEnrollmentStore(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_workload_enrollment_runtime", "iori_workload_enrollment_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_workload_enrollment_test`)
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_workload_enrollment_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{
			`DROP DATABASE iori_workload_enrollment_test`, `DROP ROLE iori_workload_enrollment_runtime`,
		} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up workload enrollment fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("install workload enrollment schema: %v", err)
	}
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_workload_enrollment_runtime`)
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}

	first, confirmFirst := reserveWorkloadEnrollmentApplication(t, repo)
	if _, err := repo.EnrollWorkloadIdentity(ctx, first); !errors.Is(err, ErrRegistrationParentUnconfirmed) {
		t.Fatalf("enrolled unconfirmed application: %v", err)
	}
	confirmFirst()

	foreign := first
	foreign.Creator.ClientID = "other-portal-client"
	if _, err := repo.EnrollWorkloadIdentity(ctx, foreign); !errors.Is(err, ErrNotFound) {
		t.Fatalf("enrolled from a different creator client: %v", err)
	}
	wrongVersion := first
	wrongVersion.Enrollment.NativeSourceVersion = first.Enrollment.NativeSourceVersion.Add(time.Microsecond)
	if _, err := repo.EnrollWorkloadIdentity(ctx, wrongVersion); !errors.Is(err, ErrProofConflict) {
		t.Fatalf("enrolled from a different registration version: %v", err)
	}
	expired := first
	expired.Enrollment.ExpiresAt = time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	if _, err := repo.EnrollWorkloadIdentity(ctx, expired); !errors.Is(err, ErrWorkloadEnrollmentInvalid) {
		t.Fatalf("enrolled an expired key: %v", err)
	}
	if receipt, err := repo.GetReceipt(ctx, expired.OperationID); err != nil || receipt != nil {
		t.Fatalf("rejected enrollment left an operation: %+v, %v", receipt, err)
	}
	assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.workload_enrollments`)

	failing, err := New(runtime, readinessFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := failing.EnrollWorkloadIdentity(ctx, first); !errors.Is(err, ErrWALUnavailable) || receipt != nil {
		t.Fatalf("returned success before WAL confirmation: %+v, %v", receipt, err)
	}
	retry := first
	retry.OperationID, retry.RequestID = ids.NewID("ior"), "retry"
	receipt, err := repo.EnrollWorkloadIdentity(ctx, retry)
	if err != nil || receipt == nil || receipt.ID != first.OperationID || receipt.Result != ResultWorkloadEnrolled {
		t.Fatalf("exact retry after failed acknowledgment: %+v, %v", receipt, err)
	}
	if selected, err := failing.ReadWorkloadEnrollment(ctx, first.Enrollment.Address, first.Enrollment.ClusterID); !errors.Is(err, ErrWALUnavailable) || selected != nil {
		t.Fatalf("exposed a selection before WAL confirmation: %+v, %v", selected, err)
	}
	if selected, err := failing.ReadOwnedWorkloadEnrollment(ctx, first.Enrollment.Address, first.Enrollment.ClusterID,
		first.OperationID, first.Creator); !errors.Is(err, ErrWALUnavailable) || selected != nil {
		t.Fatalf("exposed an owned selection before WAL confirmation: %+v, %v", selected, err)
	}
	if selected, operationID, err := failing.ReadCurrentOwnedWorkloadEnrollment(ctx, first.Enrollment.Address,
		first.Enrollment.ClusterID, first.Creator); !errors.Is(err, ErrWALUnavailable) || selected != nil || operationID != "" {
		t.Fatalf("exposed a current owned selection before WAL confirmation: %+v, %q, %v", selected, operationID, err)
	}
	if selected, err := repo.ReadOwnedWorkloadEnrollment(ctx, first.Enrollment.Address, first.Enrollment.ClusterID,
		first.OperationID, first.Creator); err != nil || selected == nil || *selected != first.Enrollment {
		t.Fatalf("did not return the original owned selection: %+v, %v", selected, err)
	}

	altered := retry
	altered.Enrollment.Audience += "-altered"
	if _, err := repo.FindWorkloadEnrollmentReceipt(ctx, altered); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("accepted changed audience on replay: %v", err)
	}
	altered = retry
	altered.Enrollment.ServiceAccountOperationID = ids.NewID("iop")
	if receipt, err := repo.FindWorkloadEnrollmentReceipt(ctx, altered); !errors.Is(err, ErrIdempotencyConflict) || receipt != nil {
		t.Fatalf("accepted changed service account operation on replay: %+v, %v", receipt, err)
	}
	if receipt, err := repo.EnrollWorkloadIdentity(ctx, altered); !errors.Is(err, ErrIdempotencyConflict) || receipt != nil {
		t.Fatalf("accepted changed service account operation in a replayed enrollment: %+v, %v", receipt, err)
	}
	altered = nextWorkloadEnrollment(first)
	altered.Enrollment.ServiceAccountOperationID = ids.NewID("iop")
	if receipt, err := repo.EnrollWorkloadIdentity(ctx, altered); !errors.Is(err, ErrWorkloadEnrollmentConflict) || receipt != nil {
		t.Fatalf("allowed changing the creation operation for the same service account: %+v, %v", receipt, err)
	}
	otherCL := nextWorkloadEnrollment(first)
	otherCL.Enrollment.ClusterID = "workload-cluster02"
	otherCL.ExpectedClientID = ""
	if _, err := repo.EnrollWorkloadIdentity(ctx, otherCL); err != nil {
		t.Fatalf("same application cannot retain its identity in a second cluster: %v", err)
	}
	otherApp, confirmOtherApp := reserveWorkloadEnrollmentApplication(t, repo)
	confirmOtherApp()
	for name, reuseField := range map[string]func(*WorkloadEnrollment){
		"service account":    func(e *WorkloadEnrollment) { e.ServiceAccountID = first.Enrollment.ServiceAccountID },
		"creation operation": func(e *WorkloadEnrollment) { e.ServiceAccountOperationID = first.Enrollment.ServiceAccountOperationID },
		"client":             func(e *WorkloadEnrollment) { e.ClientID = first.Enrollment.ClientID },
		"issuance operation": func(e *WorkloadEnrollment) { e.KanameOperationID = first.Enrollment.KanameOperationID },
	} {
		reuse := otherApp
		reuseField(&reuse.Enrollment)
		if _, err := repo.EnrollWorkloadIdentity(ctx, reuse); !errors.Is(err, ErrWorkloadEnrollmentConflict) {
			t.Fatalf("reused another tenant's %s: %v", name, err)
		}
	}
	if _, err := repo.EnrollWorkloadIdentity(ctx, otherApp); err != nil {
		t.Fatalf("failed reuse leaked a binding or receipt: %v", err)
	}

	start := make(chan struct{})
	type result struct {
		request WorkloadEnrollmentRequest
		err     error
	}
	results := make(chan result, 2)
	for range 2 {
		rotation := nextWorkloadEnrollment(first)
		go func() {
			<-start
			_, err := repo.EnrollWorkloadIdentity(ctx, rotation)
			results <- result{request: rotation, err: err}
		}()
	}
	close(start)
	var winner, loser WorkloadEnrollmentRequest
	for range 2 {
		outcome := <-results
		switch {
		case outcome.err == nil:
			winner = outcome.request
		case errors.Is(outcome.err, ErrWorkloadEnrollmentConflict):
			loser = outcome.request
		default:
			t.Fatalf("rotation failed without CAS conflict: %v", outcome.err)
		}
	}
	if winner.OperationID == "" || loser.OperationID == "" {
		t.Fatal("rotation did not accept exactly one contender")
	}
	selected, err := repo.ReadWorkloadEnrollment(ctx, first.Enrollment.Address, first.Enrollment.ClusterID)
	if err != nil || selected == nil || *selected != winner.Enrollment {
		t.Fatalf("read wrong active enrollment: %+v, %v", selected, err)
	}
	retrieved, err := repo.FindWorkloadEnrollmentReceipt(ctx, retry)
	if err != nil || retrieved == nil || retrieved.ID != first.OperationID {
		t.Fatalf("rotation lost historical receipt: %+v, %v", retrieved, err)
	}
	resultReceipt, err := repo.GetReceipt(ctx, loser.OperationID)
	if err != nil || resultReceipt != nil {
		t.Fatalf("failed CAS left an operation: %+v, %v", resultReceipt, err)
	}
	restoreOldKey := nextWorkloadEnrollment(winner)
	restoreOldKey.Enrollment.ClientID = first.Enrollment.ClientID
	if _, err := repo.EnrollWorkloadIdentity(ctx, restoreOldKey); !errors.Is(err, ErrWorkloadEnrollmentConflict) {
		t.Fatalf("superseded key was reusable: %v", err)
	}
	t.Run("owned_read", func(t *testing.T) {
		testOwnedWorkloadEnrollment(t, repo, admin, first, winner, loser, otherCL, otherApp)
	})

	tx, err := runtime.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := scopeTransaction(ctx, tx, first.Enrollment.Address); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM iori.workload_enrollments WHERE application_id = $1`,
		otherApp.Enrollment.Address.ApplicationID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("read foreign enrollment through RLS: %d, %v", count, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Exec(ctx, `UPDATE iori.workload_enrollments SET audience = 'other'`); err == nil {
		t.Fatal("runtime can write around the enrollment transaction")
	} else {
		assertReservationSQLState(t, err, "42501")
	}

	t.Run("installation_history", func(t *testing.T) {
		testInstallationWorkloadEnrollmentHistory(t, repo, failing, admin, runtime, first, winner, otherCL, otherApp)
	})

	if err := Rollback(ctx, admin); err != nil {
		t.Fatalf("rollback with committed workload enrollment receipts: %v", err)
	}
}

func testOwnedWorkloadEnrollment(t *testing.T, repo *Store, admin *pgxpool.Pool,
	first, latest, rejected, otherCluster, otherApp WorkloadEnrollmentRequest,
) {
	t.Helper()
	ctx := t.Context()
	address, clusterID := latest.Enrollment.Address, latest.Enrollment.ClusterID
	if selected, err := repo.ReadOwnedWorkloadEnrollment(ctx, address, clusterID, latest.OperationID, latest.Creator); err != nil ||
		selected == nil || *selected != latest.Enrollment {
		t.Fatalf("read wrong current owned enrollment: %+v, %v", selected, err)
	}
	for _, request := range []WorkloadEnrollmentRequest{latest, otherCluster, otherApp} {
		selected, operationID, err := repo.ReadCurrentOwnedWorkloadEnrollment(ctx, request.Enrollment.Address,
			request.Enrollment.ClusterID, request.Creator)
		if err != nil || selected == nil || *selected != request.Enrollment || operationID != request.OperationID {
			t.Fatalf("read wrong owned enrollment without receipt ID: %+v, %q, %v", selected, operationID, err)
		}
	}

	wrongAccount, wrongProject, wrongApplication := address, address, address
	wrongAccount.AccountID = otherApp.Enrollment.Address.AccountID
	wrongProject.ProjectID = otherApp.Enrollment.Address.ProjectID
	wrongApplication.ApplicationID = otherApp.Enrollment.Address.ApplicationID
	wrongUser, wrongKind, wrongClient := latest.Creator, latest.Creator, latest.Creator
	wrongUser.SubjectID = otherApp.Creator.SubjectID
	wrongKind.SubjectKind = "service_account"
	wrongClient.ClientID = "other-portal-client"
	for _, tc := range []struct {
		name                   string
		address                Address
		clusterID, operationID string
		creator                Creator
	}{
		{"empty operation ID", address, clusterID, "", latest.Creator},
		{"superseded receipt", address, clusterID, first.OperationID, latest.Creator},
		{"missing receipt", address, clusterID, rejected.OperationID, latest.Creator},
		{"Kaname operation", address, clusterID, latest.Enrollment.KanameOperationID, latest.Creator},
		{"receipt from another cluster", address, clusterID, otherCluster.OperationID, latest.Creator},
		{"receipt from another application", address, clusterID, otherApp.OperationID, latest.Creator},
		{"account", wrongAccount, clusterID, latest.OperationID, latest.Creator},
		{"project", wrongProject, clusterID, latest.OperationID, latest.Creator},
		{"application", wrongApplication, clusterID, latest.OperationID, latest.Creator},
		{"cluster", address, otherCluster.Enrollment.ClusterID, latest.OperationID, latest.Creator},
		{"subject", address, clusterID, latest.OperationID, wrongUser},
		{"kind", address, clusterID, latest.OperationID, wrongKind},
		{"client", address, clusterID, latest.OperationID, wrongClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if selected, err := repo.ReadOwnedWorkloadEnrollment(t.Context(), tc.address, tc.clusterID, tc.operationID,
				tc.creator); err != nil || selected != nil {
				t.Fatalf("unexpected owned enrollment: %+v, %v", selected, err)
			}
		})
	}
	for _, tc := range []struct {
		name      string
		address   Address
		clusterID string
		creator   Creator
	}{
		{"foreign tenant", otherApp.Enrollment.Address, clusterID, latest.Creator},
		{"account", wrongAccount, clusterID, latest.Creator},
		{"project", wrongProject, clusterID, latest.Creator},
		{"application", wrongApplication, clusterID, latest.Creator},
		{"absent cluster", address, "unregistered-cluster", latest.Creator},
		{"subject", address, clusterID, wrongUser},
		{"kind", address, clusterID, wrongKind},
		{"client", address, clusterID, wrongClient},
	} {
		t.Run("current/"+tc.name, func(t *testing.T) {
			assertNoCurrentOwnedWorkloadEnrollment(t, repo, tc.address, tc.clusterID, tc.creator)
		})
	}

	t.Run("confirmed_version", func(t *testing.T) {
		version := latest.Enrollment.NativeSourceVersion
		const updateVersion = `UPDATE iori.workload_enrollments SET native_source_version=$1 WHERE operation_id=$2`
		updated, err := admin.Exec(ctx, updateVersion, version.Add(time.Microsecond), latest.OperationID)
		if err != nil || updated.RowsAffected() != 1 {
			t.Fatalf("change current enrollment source version: %v", err)
		}
		t.Cleanup(func() {
			updated, err := admin.Exec(ctx, updateVersion, version, latest.OperationID)
			if err != nil || updated.RowsAffected() != 1 {
				t.Errorf("restore current enrollment source version: %v", err)
			}
		})
		for _, operationID := range []string{latest.OperationID, first.OperationID} {
			if selected, err := repo.ReadOwnedWorkloadEnrollment(t.Context(), address, clusterID, operationID,
				latest.Creator); err != nil || selected != nil {
				t.Fatalf("returned a selection after its current generation diverged from registration: %+v, %v", selected, err)
			}
		}
		assertNoCurrentOwnedWorkloadEnrollment(t, repo, address, clusterID, latest.Creator)
	})
	t.Run("expired_generation", func(t *testing.T) {
		const query = `UPDATE iori.workload_enrollments SET expires_at=$1 WHERE operation_id=$2`
		updateFixtureValue(t, admin, query, time.Now().UTC().Add(-time.Minute), latest.Enrollment.ExpiresAt, latest.OperationID)
		assertNoCurrentOwnedWorkloadEnrollment(t, repo, address, clusterID, latest.Creator)
		if selected, err := repo.ReadWorkloadEnrollment(t.Context(), address, clusterID); err != nil || selected == nil ||
			selected.ClientID != latest.Enrollment.ClientID || time.Now().Before(selected.ExpiresAt) {
			t.Fatalf("expired generation lost its CAS base: %+v, %v", selected, err)
		}
	})
	t.Run("receipt_client_no_fallback", func(t *testing.T) {
		const query = `UPDATE iori.operation_receipts SET client_id=$1 WHERE operation_id=$2`
		updateFixtureValue(t, admin, query, wrongClient.ClientID, latest.Creator.ClientID, latest.OperationID)
		assertNoCurrentOwnedWorkloadEnrollment(t, repo, address, clusterID, latest.Creator)
		assertNoCurrentOwnedWorkloadEnrollment(t, repo, address, clusterID, wrongClient)
	})
}

func assertNoCurrentOwnedWorkloadEnrollment(t *testing.T, repo *Store, address Address, clusterID string, creator Creator) {
	t.Helper()
	if selected, operationID, err := repo.ReadCurrentOwnedWorkloadEnrollment(t.Context(), address, clusterID, creator); err != nil ||
		selected != nil || operationID != "" {
		t.Fatalf("unexpected current owned enrollment: %+v, %q, %v", selected, operationID, err)
	}
}

func updateFixtureValue(t *testing.T, admin *pgxpool.Pool, query string, newValue, oldValue any, operationID string) {
	t.Helper()
	update := func(value any) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if updated, err := admin.Exec(ctx, query, value, operationID); err != nil || updated.RowsAffected() != 1 {
			t.Fatalf("update fixture for operation %s: %v", operationID, err)
		}
	}
	update(newValue)
	t.Cleanup(func() { update(oldValue) })
}

func testInstallationWorkloadEnrollmentHistory(t *testing.T, repo, failing *Store, admin, runtime *pgxpool.Pool,
	first, winner, otherCL, otherApp WorkloadEnrollmentRequest,
) {
	t.Helper()
	ctx := t.Context()
	installation := WorkloadEnrollmentInstallation{
		ControllerHomeAccountID: ids.NewID("acc"), ControllerSubjectID: ids.NewID("sva"), TargetID: "initial-workload",
		ClusterID: first.Enrollment.ClusterID, Audience: first.Enrollment.Audience,
	}
	if page, err := repo.ListInstallationWorkloadEnrollmentHistory(ctx, installation, "", 2); err != nil || len(page) != 0 {
		t.Fatalf("unassigned applications disclosed in retirement history: %+v, %v", page, err)
	}
	application := first.Enrollment.Address
	if got, err := repo.ListApplicationWorkloadEnrollmentHistory(ctx, installation, application, "", 2); err != nil || len(got) != 0 {
		t.Fatalf("scoped history disclosed unassigned keys: %+v, %v", got, err)
	}
	address := assignHistoryFixture(t, repo, first, installation)
	other := installation
	other.ControllerSubjectID = ids.NewID("sva")
	assignHistoryFixture(t, repo, otherApp, other)
	ownHome := installation
	ownHome.ControllerHomeAccountID = otherApp.Enrollment.Address.AccountID
	sibling := assignHistoryFixture(t, repo, otherApp, ownHome)
	t.Run("application_controller_targets", func(t *testing.T) {
		subject := installation.ControllerSubjectID
		for _, want := range []Address{address, sibling} {
			app := want
			app.EnvironmentID = ""
			got, err := repo.ListApplicationControllerTargets(t.Context(), app, subject)
			if err != nil || len(got) != 1 || got[0].Address != want || got[0].Latest == nil || got[0].Latest.ControllerSubjectID != subject {
				t.Fatalf("scoped targets for %+v: %+v, %v", app, got, err)
			}
		}
		if got, err := repo.ListApplicationControllerTargets(t.Context(), application, other.ControllerSubjectID); err != nil || len(got) != 0 {
			t.Fatalf("foreign controller received targets: %+v, %v", got, err)
		}
		for _, id := range []string{subject, other.ControllerSubjectID} {
			if got, err := failing.ListApplicationControllerTargets(t.Context(), application, id); got != nil || !errors.Is(err, ErrWALUnavailable) {
				t.Fatalf("targets exposed before WAL confirmation: %+v, %v", got, err)
			}
		}
		for _, invalid := range []Address{address, {}, {AccountID: application.AccountID, ProjectID: application.ProjectID}} {
			if got, err := repo.ListApplicationControllerTargets(t.Context(), invalid, subject); got != nil || !errors.Is(err, ErrWorkloadEnrollmentInvalid) {
				t.Fatalf("invalid application scope: %+v, %v", got, err)
			}
		}
		if got, err := repo.ListApplicationControllerTargets(t.Context(), application, ""); got != nil || !errors.Is(err, ErrWorkloadEnrollmentInvalid) {
			t.Fatalf("empty controller: %+v, %v", got, err)
		}
	})

	// Transfer the first Environment to a different controller and target.
	// Current assignment discovery can no longer see this application.
	transfer := assignmentFixtureRequest(address, other.ControllerSubjectID, ids.NewID("ior"), 1)
	transfer.Receipt.ID = ids.NewID("ior")
	if saved, err := repo.RequestAssignment(ctx, transfer); err != nil || saved == nil || saved.AssignmentGeneration != 2 {
		t.Fatalf("transfer history fixture: %+v, %v", saved, err)
	}

	// Keys in another cluster or audience stay on their own history surface.
	otherAudience := nextWorkloadEnrollment(winner)
	otherAudience.Enrollment.Audience += "-other"
	if receipt, err := repo.EnrollWorkloadIdentity(ctx, otherAudience); err != nil || receipt == nil {
		t.Fatalf("enroll a key for another audience: %+v, %v", receipt, err)
	}

	// Model the passage of time and loss of live registration without waiting
	// for an issued key to expire or removing its historical receipt.
	oldExpiry := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	changed, err := admin.Exec(ctx, `UPDATE iori.workload_enrollments SET expires_at=$1 WHERE client_id=$2`,
		oldExpiry, first.Enrollment.ClientID)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatalf("expire a historical key: %v", err)
	}
	changed, err = admin.Exec(ctx, `UPDATE iori.applications SET confirmed=false
		WHERE (account_id,project_id,application_id)=($1,$2,$3)`, address.args()[:3]...)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatalf("withdraw fixture registration: %v", err)
	}
	if current, err := repo.ReadWorkloadEnrollment(ctx, first.Enrollment.Address, installation.ClusterID); err != nil || current != nil {
		t.Fatalf("live selection survived registration withdrawal: %+v, %v", current, err)
	}
	if current, err := repo.ReadOwnedWorkloadEnrollment(ctx, otherAudience.Enrollment.Address, otherAudience.Enrollment.ClusterID,
		otherAudience.OperationID, otherAudience.Creator); err != nil || current != nil {
		t.Fatalf("owned selection survived registration withdrawal: %+v, %v", current, err)
	}

	page, err := repo.ListInstallationWorkloadEnrollmentHistory(ctx, installation, "", 2)
	if err != nil || len(page) != 2 || page[0].ClientID >= page[1].ClientID {
		t.Fatalf("want two sorted historical keys: %+v, %v", page, err)
	}
	want := map[string]WorkloadEnrollmentHistoryEntry{
		first.Enrollment.ClientID: {
			Address: first.Enrollment.Address, ServiceAccountID: first.Enrollment.ServiceAccountID,
			ClientID: first.Enrollment.ClientID, Generation: 1, ExpiresAt: oldExpiry,
		},
		winner.Enrollment.ClientID: {
			Address: winner.Enrollment.Address, ServiceAccountID: winner.Enrollment.ServiceAccountID,
			ClientID: winner.Enrollment.ClientID, Generation: 2, ExpiresAt: winner.Enrollment.ExpiresAt,
		},
	}
	for _, entry := range page {
		if entry != want[entry.ClientID] {
			t.Fatalf("unexpected enrollment history: %+v", entry)
		}
	}
	for i, after := range []string{"", page[0].ClientID} {
		got, err := repo.ListInstallationWorkloadEnrollmentHistory(ctx, installation, after, 1)
		if err != nil || len(got) != 1 || got[0] != page[i] {
			t.Fatalf("page after %q: %+v, %v", after, got, err)
		}
	}
	if got, err := repo.ListInstallationWorkloadEnrollmentHistory(ctx, installation, page[1].ClientID, 1); err != nil || len(got) != 0 {
		t.Fatalf("terminal cursor repeated data: %+v, %v", got, err)
	}
	newCluster := installation
	newCluster.ClusterID = otherCL.Enrollment.ClusterID
	newAudience := installation
	newAudience.Audience = otherAudience.Enrollment.Audience
	foreignHome := installation
	foreignHome.ControllerHomeAccountID = ids.NewID("acc")
	foreignTarget := installation
	foreignTarget.TargetID = "other-workload-target"
	for _, tc := range []struct {
		name string
		pin  WorkloadEnrollmentInstallation
		want string
	}{
		{"cluster", newCluster, otherCL.Enrollment.ClientID},
		{"audience", newAudience, otherAudience.Enrollment.ClientID},
		{"controller", other, otherApp.Enrollment.ClientID},
		{"ordinary home assignment", ownHome, otherApp.Enrollment.ClientID},
		{"home", foreignHome, ""},
		{"target", foreignTarget, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := repo.ListInstallationWorkloadEnrollmentHistory(t.Context(), tc.pin, "", 2)
			if err != nil || (tc.want == "" && len(got) != 0) ||
				(tc.want != "" && (len(got) != 1 || got[0].ClientID != tc.want)) {
				t.Fatalf("installation history leaked or missed keys: %+v, %v", got, err)
			}
		})
	}
	if got, err := failing.ListInstallationWorkloadEnrollmentHistory(ctx, installation, "", 2); got != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("history exposed before WAL confirmation: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		cursor string
		limit  int
	}{{"foreign-cursor", 1}, {"", 0}, {"", MaxWorkloadEnrollmentHistoryPage + 1}} {
		if got, err := repo.ListInstallationWorkloadEnrollmentHistory(ctx, installation, tc.cursor, tc.limit); got != nil ||
			!errors.Is(err, ErrWorkloadEnrollmentInvalid) {
			t.Fatalf("accepted an invalid history page request: %+v, %v", got, err)
		}
	}
	var broadlyCallable bool
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.has_function_privilege('iori_resolver', p.oid, 'EXECUTE')
		OR EXISTS (SELECT FROM pg_catalog.aclexplode(p.proacl) AS a WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
		FROM pg_catalog.pg_proc AS p
		WHERE p.oid = 'iori.installation_workload_enrollment_history(text,text,text,text,text,integer)'::regprocedure`).Scan(&broadlyCallable); err != nil || broadlyCallable {
		t.Fatalf("history routine is executable outside the runtime role: %v, %v", broadlyCallable, err)
	}
	testHistorySQLScope(t, runtime, installation, address)

	// A second application belongs to the same installation. Filtering after a
	// global LIMIT would now lose a key, repeat a page, or expose another app.
	assignHistoryFixture(t, repo, otherApp, installation)
	t.Run("application history", func(t *testing.T) {
		for i, cursor := range []string{"", page[0].ClientID, page[1].ClientID} {
			got, err := repo.ListApplicationWorkloadEnrollmentHistory(t.Context(), installation, application, cursor, 1)
			if err != nil || (i < 2 && (len(got) != 1 || got[0] != page[i])) || (i == 2 && len(got) != 0) {
				t.Fatalf("scoped page %d changed: %+v, %v", i, got, err)
			}
		}
		second := otherApp.Enrollment.Address
		for _, tc := range []struct {
			name   string
			pin    WorkloadEnrollmentInstallation
			app    Address
			client string
		}{
			{"same installation", installation, second, otherApp.Enrollment.ClientID},
			{"ordinary home", ownHome, second, otherApp.Enrollment.ClientID},
			{"other cluster", newCluster, application, otherCL.Enrollment.ClientID},
			{"other audience", newAudience, application, otherAudience.Enrollment.ClientID},
			{"controller", other, application, ""},
			{"controller home", foreignHome, application, ""},
			{"target", foreignTarget, application, ""},
			{"wrong account", installation, Address{AccountID: second.AccountID, ProjectID: application.ProjectID, ApplicationID: application.ApplicationID}, ""},
			{"wrong project", installation, Address{AccountID: application.AccountID, ProjectID: second.ProjectID, ApplicationID: application.ApplicationID}, ""},
			{"wrong application", installation, Address{AccountID: application.AccountID, ProjectID: application.ProjectID, ApplicationID: second.ApplicationID}, ""},
		} {
			got, err := repo.ListApplicationWorkloadEnrollmentHistory(t.Context(), tc.pin, tc.app, "", 2)
			if err != nil || (tc.client == "" && len(got) != 0) ||
				(tc.client != "" && (len(got) != 1 || got[0].ClientID != tc.client || got[0].Address != tc.app)) {
				t.Errorf("%s: unexpected application history: %+v, %v", tc.name, got, err)
			}
		}
		if got, err := failing.ListApplicationWorkloadEnrollmentHistory(t.Context(), installation, application, "", 2); got != nil || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("scoped history exposed before WAL confirmation: %+v, %v", got, err)
		}
		for _, invalid := range []Address{{}, address, {AccountID: application.AccountID, ProjectID: application.ProjectID},
			{AccountID: application.AccountID, ProjectID: "not-a-project", ApplicationID: application.ApplicationID}} {
			if got, err := repo.ListApplicationWorkloadEnrollmentHistory(t.Context(), installation, invalid, "", 2); got != nil || !errors.Is(err, ErrWorkloadEnrollmentInvalid) {
				t.Fatalf("invalid scope allowed: %+v, %v", got, err)
			}
		}
	})
}

func assignHistoryFixture(t *testing.T, repo *Store, enrollment WorkloadEnrollmentRequest, installation WorkloadEnrollmentInstallation) Address {
	t.Helper()
	ctx := t.Context()
	app := enrollment.Enrollment.Address
	reserve := fixtureReservation(app.ProjectID, app.ApplicationID, "ien-"+strings.TrimPrefix(ids.NewID("ien"), "ien"), ids.NewID("ior"))
	reserve.Address.AccountID = app.AccountID
	reserve.SubjectID, reserve.ClientID = enrollment.Creator.SubjectID, enrollment.Creator.ClientID
	if _, err := repo.ReserveEnvironment(ctx, reserve); err != nil {
		t.Fatalf("reserve assignment history environment: %v", err)
	}
	confirm := confirmationFixtureRequest(reserve.Address, ConfirmEnvironmentRPC, ids.NewID("ior"))
	confirm.OwnerAccountID = app.AccountID
	confirm.SubjectID, confirm.SubjectKind, confirm.ClientID = enrollment.Creator.SubjectID, enrollment.Creator.SubjectKind, enrollment.Creator.ClientID
	confirm.NativeSourceVersion = enrollment.Enrollment.NativeSourceVersion
	if _, err := repo.ConfirmRegistration(ctx, confirm, func(Registration, *Receipt) (ProofBinding, error) {
		return ProofBinding{NativeSourceVersion: enrollment.Enrollment.NativeSourceVersion}, nil
	}); err != nil {
		t.Fatalf("confirm assignment history environment: %v", err)
	}
	assignment := assignmentFixtureRequest(reserve.Address, installation.ControllerSubjectID, ids.NewID("ior"), 0)
	assignment.Receipt.ID = ids.NewID("ior")
	assignment.InitialWorkloadPlacement = true
	if installation.ControllerHomeAccountID != app.AccountID {
		assignment.ControllerHomeAccountID = installation.ControllerHomeAccountID
	}
	assignment.Targets, assignment.TargetsDigest, _ = CanonicalFenceTargets([]FenceTarget{{Kind: "workloads", TargetID: installation.TargetID}})
	if saved, err := repo.RequestAssignment(ctx, assignment); err != nil || saved == nil || saved.AssignmentGeneration != 1 {
		t.Fatalf("assign history environment: %+v, %v", saved, err)
	}
	return reserve.Address
}

func testHistorySQLScope(t *testing.T, runtime *pgxpool.Pool, pin WorkloadEnrollmentInstallation, assigned Address) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		scope  Address
		cursor string
		limit  int
		want   int
	}{
		{"home", Address{AccountID: pin.ControllerHomeAccountID}, "", 128, 2},
		{"unscoped", Address{}, "", 128, 0},
		{"project", Address{AccountID: pin.ControllerHomeAccountID, ProjectID: assigned.ProjectID}, "", 128, 0},
		{"application", Address{AccountID: pin.ControllerHomeAccountID, ApplicationID: assigned.ApplicationID}, "", 128, 0},
		{"environment", Address{AccountID: pin.ControllerHomeAccountID, EnvironmentID: assigned.EnvironmentID}, "", 128, 0},
		{"tenant home", Address{AccountID: assigned.AccountID}, "", 128, 0},
		{"invalid raw cursor", Address{AccountID: pin.ControllerHomeAccountID}, "invalid", 128, 0},
		{"invalid raw limit", Address{AccountID: pin.ControllerHomeAccountID}, "", 129, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := runtime.BeginTx(t.Context(), pgx.TxOptions{AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			if err := scopeTransaction(t.Context(), tx, tc.scope); err != nil {
				t.Fatal(err)
			}
			var count int
			err = tx.QueryRow(t.Context(), `SELECT count(*) FROM iori.installation_workload_enrollment_history($1,$2,$3,$4,$5,$6)`,
				pin.ControllerSubjectID, pin.TargetID, pin.ClusterID, pin.Audience, tc.cursor, tc.limit).Scan(&count)
			if err != nil || count != tc.want {
				t.Fatalf("direct SQL scope returned %d rows, want %d: %v", count, tc.want, err)
			}
		})
	}
}

func reserveWorkloadEnrollmentApplication(t *testing.T, repo *Store) (WorkloadEnrollmentRequest, func()) {
	t.Helper()
	appID := "iap-" + strings.TrimPrefix(ids.NewID("iap"), "iap")
	reservation := fixtureReservation(ids.NewID("prj"), appID, ids.NewID("ien"), ids.NewID("ior"))
	reservation.Address.AccountID = ids.NewID("acc")
	reservation.SubjectID = "user:" + ids.NewID("usr")
	if _, err := repo.ReserveApplication(t.Context(), reservation); err != nil {
		t.Fatalf("reserve enrollment Application: %v", err)
	}
	address := reservation.Address
	address.EnvironmentID = ""
	creator := Creator{SubjectID: reservation.SubjectID, SubjectKind: reservation.SubjectKind, ClientID: reservation.ClientID}
	version := time.Now().UTC().Truncate(time.Microsecond)
	confirm := func() {
		t.Helper()
		req := confirmationFixtureRequest(address, ConfirmApplicationRPC, ids.NewID("ior"))
		req.SubjectID, req.SubjectKind, req.ClientID = creator.SubjectID, creator.SubjectKind, creator.ClientID
		req.OwnerAccountID, req.NativeSourceVersion = address.AccountID, version
		if _, err := repo.ConfirmRegistration(t.Context(), req, func(Registration, *Receipt) (ProofBinding, error) {
			return ProofBinding{NativeSourceVersion: version}, nil
		}); err != nil {
			t.Fatalf("confirm enrollment Application: %v", err)
		}
	}
	request := WorkloadEnrollmentRequest{
		Enrollment: WorkloadEnrollment{
			Address: address, ClusterID: "workload-cluster01",
			ServiceAccountID: ids.NewID("sva"), ClientID: ids.NewID("soc"), KanameOperationID: ids.NewID("iop"),
			ServiceAccountOperationID: ids.NewID("iop"),
			Audience:                  "https://vault.example.test/workload", NativeSourceVersion: version, ExpiresAt: version.Add(time.Hour),
		},
		Creator: creator, OwnerAccountID: address.AccountID,
		OperationID: ids.NewID("ior"), Key: ids.NewID("ior"), RequestID: "enroll",
	}
	return request, confirm
}

func nextWorkloadEnrollment(current WorkloadEnrollmentRequest) WorkloadEnrollmentRequest {
	next := current
	next.OperationID, next.Key = ids.NewID("ior"), ids.NewID("ior")
	next.ExpectedClientID = current.Enrollment.ClientID
	next.Enrollment.ClientID, next.Enrollment.KanameOperationID = ids.NewID("soc"), ids.NewID("iop")
	return next
}
