// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestW4StoreAssignmentBoundaries(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_w4_store_runtime", "iori_w4_store_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_w4_store_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_w4_store_test`); err != nil {
			t.Errorf("remove assignment fixture database: %v", err)
		}
	})
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_w4_store_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_w4_store_runtime`); err != nil {
			t.Errorf("remove assignment fixture role: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_w4_store_runtime`)
	reservationFixtureExec(t, admin, `
		INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ('fixture-account','assignment-project','assignment-app','assignment-app',true),
		       ('other-account','other-project','other-app','other-app',true),
		       ('fixture-account','assignment-project','unconfirmed-app','unconfirmed-app',false);
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		SELECT 'fixture-account', 'assignment-project', 'assignment-app', 'assignment-env-' || n, 'assignment-env-' || n, true
		FROM generate_series(1, 43) AS n;
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ('other-account','other-project','other-app','other-env','other-env',true),
		       ('fixture-account','assignment-project','unconfirmed-app','unconfirmed-env','unconfirmed-env',true);
		INSERT INTO iori.spec_heads (account_id, project_id, application_id, environment_id, revision)
		VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment',1);`)
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	project := Address{AccountID: "fixture-account", ProjectID: "assignment-project"}
	other := Address{AccountID: "other-account", ProjectID: "other-project", ApplicationID: "other-app", EnvironmentID: "other-env"}
	legacy := Address{AccountID: "fixture-account", ProjectID: "legacy-project", ApplicationID: "legacy-app", EnvironmentID: "legacy-environment"}
	target := func(n int) Address {
		return Address{AccountID: project.AccountID, ProjectID: project.ProjectID, ApplicationID: "assignment-app",
			EnvironmentID: fmt.Sprintf("assignment-env-%d", n)}
	}
	assertRejected := func(t *testing.T, request AssignmentRequest, want error) {
		t.Helper()
		if saved, err := repo.RequestAssignment(t.Context(), request); saved != nil || !errors.Is(err, want) {
			t.Fatalf("want %v, got %+v (%v)", want, saved, err)
		}
	}
	assign := func(t *testing.T, request AssignmentRequest, generation int64) *Receipt {
		t.Helper()
		saved, err := repo.RequestAssignment(t.Context(), request)
		if err != nil || saved == nil || saved.AssignmentGeneration != generation || saved.Revision != 0 || saved.Result != ResultRequested {
			t.Fatalf("want assignment generation %d, got %+v (%v)", generation, saved, err)
		}
		return saved
	}
	checkCount := func(t *testing.T, address Address, subject string, want int) {
		t.Helper()
		states, err := repo.ListControllerTargets(t.Context(), address, subject)
		if err != nil || len(states) != want || !slices.IsSortedFunc(states, func(a, b AssignmentState) int {
			return cmp.Compare(a.Address.EnvironmentID, b.Address.EnvironmentID)
		}) {
			t.Fatalf("want %d sorted controller targets, got %d (%v)", want, len(states), err)
		}
	}

	t.Run("scoped_cas_replay_and_rollback", func(t *testing.T) {
		request := assignmentFixtureRequest(legacy, "controller-a", "legacy-assignment", 0)
		assertRejected(t, request, ErrRevisionConflict)
		request.ExpectedRevision = 1
		badPlan := request
		badPlan.Targets = []FenceTarget{{Kind: "workloads", TargetID: "altered-owner"}}
		_, err := repo.RequestAssignment(t.Context(), badPlan)
		assertReservationSQLState(t, err, "23514")
		badAudit := request
		badAudit.RequestID = ""
		_, err = repo.RequestAssignment(t.Context(), badAudit)
		assertReservationSQLState(t, err, "23514")
		first := assign(t, request, 1)
		unconfirmed := assignmentFixtureRequest(Address{project.AccountID, project.ProjectID, "unconfirmed-app", "unconfirmed-env"},
			"controller-a", "unconfirmed-assignment", 0)
		assertRejected(t, unconfirmed, ErrNotFound)
		misaddressed := request
		misaddressed.Receipt.Address.ProjectID = project.ProjectID
		assertRejected(t, misaddressed, ErrNotFound)

		// A privileged fixture represents prior data with second-precision times.
		reservationFixtureExec(t, admin, `
			UPDATE iori.assignment_generations SET requested_boundary = NULL WHERE environment_id = 'legacy-environment';
			INSERT INTO iori.assignment_activations (account_id, project_id, application_id, environment_id, generation, activated_at, base_revision, evidence)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment',1,date_trunc('second',clock_timestamp()),1,'{"fixture":true}');
			UPDATE iori.assignment_heads SET active_generation = 1 WHERE environment_id = 'legacy-environment';`)
		checkCount(t, legacy, "controller-a", 1)
		transfer := assignmentFixtureRequest(legacy, "controller-b", "legacy-transfer", 1)
		transfer.ExpectedRevision = 1
		assign(t, transfer, 2)
		state, err := repo.ReadAssignment(t.Context(), legacy)
		if err != nil || state.Active == nil || state.Active.Generation != 1 || state.Active.ActivatedAt == nil ||
			!state.Active.RequestedBoundary.Equal(state.Active.RequestedAt.Add(time.Second)) ||
			state.Active.ActivatedBoundary == nil || !state.Active.ActivatedBoundary.Equal(state.Active.ActivatedAt.Add(time.Second)) ||
			state.Latest == nil || state.Latest.Generation != 2 || state.Latest.ActivatedAt != nil ||
			state.Current == nil || state.Current.Revision != 1 || string(state.Current.Spec) != "{}" {
			t.Fatalf("historical active and latest pending diverged: %+v (%v)", state, err)
		}
		checkCount(t, legacy, "controller-a", 0)
		checkCount(t, legacy, "controller-b", 1)
		replay := assign(t, request, 1)
		if replay.ID != first.ID || !replay.CommittedAt.Equal(first.CommittedAt) {
			t.Fatalf("superseded assignment replay changed receipt: %+v", replay)
		}
		request.Receipt.RequestHash = make([]byte, sha256.Size)
		assertRejected(t, request, ErrIdempotencyConflict)
		stale := assignmentFixtureRequest(legacy, "controller-b", "old-base", 1)
		stale.ExpectedRevision = 1
		assertRejected(t, stale, ErrAssignmentConflict)
		if receipt, err := repo.FindAssignmentReceipt(t.Context(), legacy, first.SubjectID, first.Key, "foreign-owner"); receipt != nil || !errors.Is(err, ErrNotFound) {
			t.Fatalf("other owner retrieved a receipt: %+v (%v)", receipt, err)
		}
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.assignment_generations WHERE environment_id = 'legacy-environment'`)
	})

	t.Run("concurrent_last_slot_transfer_and_controller_scope", func(t *testing.T) {
		for n := 1; n < MaxControllerTargets; n++ {
			assign(t, assignmentFixtureRequest(target(n), "controller-a", fmt.Sprintf("fill-%d", n), 0), 1)
		}
		start := make(chan struct{})
		outcomes := make(chan error, 2)
		for _, n := range []int{40, 41} {
			go func() {
				<-start
				_, err := repo.RequestAssignment(t.Context(), assignmentFixtureRequest(target(n), "controller-a", fmt.Sprintf("race-%d", n), 0))
				outcomes <- err
			}()
		}
		close(start)
		first, second := <-outcomes, <-outcomes
		if second == nil {
			first, second = second, first
		}
		if first != nil || !errors.Is(second, ErrAssignmentLimit) {
			t.Fatalf("last slot: want one success and one quota conflict, got %v and %v", first, second)
		}
		checkCount(t, project, "controller-a", MaxControllerTargets)
		assign(t, assignmentFixtureRequest(target(1), "controller-a", "same-owner-at-cap", 1), 2)
		assign(t, assignmentFixtureRequest(other, "controller-a", "other-project-same-owner", 0), 1)
		checkCount(t, other, "controller-a", 1)
		assign(t, assignmentFixtureRequest(target(1), "controller-b", "release-quota", 2), 3)
		assign(t, assignmentFixtureRequest(target(42), "controller-a", "reuse-released-quota", 0), 1)
		checkCount(t, project, "controller-a", MaxControllerTargets)
		checkCount(t, project, "controller-b", 1)

		assign(t, assignmentFixtureRequest(target(2), "controller-b", "make-room-for-transfer", 1), 2)
		startTransfers := make(chan struct{})
		for _, request := range []AssignmentRequest{
			assignmentFixtureRequest(target(42), "controller-b", "transfer-a-to-b", 1),
			assignmentFixtureRequest(target(1), "controller-a", "transfer-b-to-a", 3),
		} {
			go func() {
				<-startTransfers
				_, err := repo.RequestAssignment(t.Context(), request)
				outcomes <- err
			}()
		}
		close(startTransfers)
		for range 2 {
			if err := <-outcomes; err != nil {
				t.Errorf("opposite transfer from a different environment: %v", err)
			}
		}
		checkCount(t, project, "controller-a", MaxControllerTargets-1)
		checkCount(t, project, "controller-b", 2)
	})

	t.Run("project_discovery_uses_latest_assignment_account_and_subject", func(t *testing.T) {
		for _, tc := range []struct {
			account, subject, after string
			limit                   int
			want                    []string
		}{
			{project.AccountID, "controller-a", "", 2, []string{project.ProjectID}},
			{other.AccountID, "controller-a", "", 2, []string{other.ProjectID}},
			{other.AccountID, "controller-b", "", 2, nil},
			{project.AccountID, "controller-b", "", 1, []string{project.ProjectID}},
			{project.AccountID, "controller-b", project.ProjectID, 1, []string{legacy.ProjectID}},
			{project.AccountID, "controller-b", legacy.ProjectID, 1, nil},
			{"unknown-account", "controller-a", "", 2, nil},
		} {
			got, err := repo.ListAssignedControllerProjects(t.Context(), tc.account, tc.subject, tc.after, tc.limit)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("projects for %s/%s after %q: got %v (%v), want %v", tc.account, tc.subject, tc.after, got, err, tc.want)
			}
		}
		accountScope := Address{AccountID: project.AccountID}
		if delay, err := repo.SpendRequestQuota(t.Context(), "service_account:controller-a", accountScope, false, true); err != nil || delay != 0 {
			t.Fatalf("charge controller account scope: %v (%v)", delay, err)
		}
		_, err := repo.SpendRequestQuota(t.Context(), "user:operator-a", accountScope, false, false)
		assertReservationSQLState(t, err, "23514")
		assertReservationCount(t, runtime, 0, `SELECT count(*) FROM iori.controller_assigned_projects('controller-a', '', 10)`)
		_, err = runtime.Exec(t.Context(), `SELECT project_id FROM iori.controller_target_counts`)
		assertReservationSQLState(t, err, "42501")
	})

	t.Run("runtime_has_no_unscoped_or_unreceipted_mutation", func(t *testing.T) {
		_, err := runtime.Exec(t.Context(), `UPDATE iori.assignment_heads SET active_generation = latest_generation`)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(t.Context(), `DELETE FROM iori.controller_target_counts`)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(t.Context(), `SELECT evidence FROM iori.assignment_activations`)
		assertReservationSQLState(t, err, "42501")
		assertReservationCount(t, runtime, 0, `SELECT count(*) FROM iori.assignment_heads`)
		tx, err := runtime.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		if _, err := tx.Exec(t.Context(), `SELECT set_config('iori.account_id','fixture-account',true), set_config('iori.project_id','assignment-project',true)`); err != nil {
			t.Fatal(err)
		}
		const direct = `SELECT count(*) FROM iori.request_assignment($1,$2,$3,$4,$5,0,0,$6,$7,'orphaned-assignment')`
		for _, test := range []struct {
			address Address
			want    int
		}{{other, 0}, {target(43), 1}} {
			request := assignmentFixtureRequest(test.address, "controller-b", "direct", 0)
			var got int
			err := tx.QueryRow(t.Context(), direct, append(test.address.args(), request.ControllerSubjectID, request.Targets, request.TargetsDigest)...).Scan(&got)
			if err != nil || got != test.want {
				t.Fatalf("unexpected direct function scope: count %d, want %d (%v)", got, test.want, err)
			}
		}
		assertReservationSQLState(t, tx.Commit(t.Context()), "23503")
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.assignment_generations WHERE environment_id = 'assignment-env-43'`)
	})

	t.Run("runtime_requires_read_committed", func(t *testing.T) {
		tx, err := runtime.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		if _, err := tx.Exec(t.Context(), `SELECT set_config('iori.account_id',$1,true), set_config('iori.project_id',$2,true)`,
			project.AccountID, project.ProjectID); err != nil {
			t.Fatal(err)
		}
		request := assignmentFixtureRequest(target(43), "controller-b", "stale-snapshot", 0)
		_, err = tx.Exec(t.Context(), `SELECT * FROM iori.request_assignment($1,$2,$3,$4,$5,0,0,$6,$7,'stale-snapshot')`,
			append(request.Receipt.Address.args(), request.ControllerSubjectID, request.Targets, request.TargetsDigest)...)
		assertReservationSQLState(t, err, "25000")
	})

	t.Run("lost_wal_confirmation_replays_the_committed_generation", func(t *testing.T) {
		address := target(43)
		request := assignmentFixtureRequest(address, "controller-b", "lost-wal-confirm", 0)
		broken, err := New(runtime, readinessFixtureWAL{})
		if err != nil {
			t.Fatal(err)
		}
		if receipt, err := broken.RequestAssignment(t.Context(), request); receipt != nil || !errors.Is(err, ErrWALAuthorityUnavailable) {
			t.Fatalf("missing WAL confirmation returned a receipt or wrong result: %+v (%v)", receipt, err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.assignment_generations WHERE environment_id = 'assignment-env-43'`)
		originalID := request.Receipt.ID
		request.Receipt.ID, request.RequestID = "unused-replay-operation", "new-correlation-id"
		replayed := assign(t, request, 1)
		if replayed.ID != originalID {
			t.Fatal("the original operation ID must survive loss of the WAL confirmation")
		}
		var generations, receipts, audits int
		err = admin.QueryRow(t.Context(), `SELECT
			(SELECT count(*) FROM iori.assignment_generations WHERE environment_id=$1),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id=$1 AND rpc=$2),
			(SELECT count(*) FROM iori.audit_events WHERE operation_id=$3)`,
			address.EnvironmentID, AssignControllerRPC, originalID).Scan(&generations, &receipts, &audits)
		if err != nil || generations != 1 || receipts != 1 || audits != 1 {
			t.Fatalf("replay changed counts: generations=%d receipts=%d audit=%d (%v)", generations, receipts, audits, err)
		}
	})

	t.Run("down_removes_only_assignment_artifacts", func(t *testing.T) {
		tx, err := admin.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		for _, migration := range slices.Backward(migrations) {
			if migration.version < 20261128050000 {
				break
			}
			if err := migration.run(t.Context(), tx, true); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(t.Context(), `DELETE FROM iori.schema_migrations WHERE version = $1`, migration.version); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.audit_events WHERE operation_id = 'legacy-operation'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.operation_receipts WHERE operation_id = 'legacy-operation' AND revision = 1`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.operation_receipts WHERE result = 'requested'`)
		// A downgraded schema is served by its matching reader. Verify the
		// original receipt and audit linkage under the scoped runtime login.
		var operation string
		err = repo.protected(t.Context(), legacy, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
			return true, tx.QueryRow(t.Context(), `SELECT a.operation_id FROM iori.audit_events AS a
                JOIN iori.operation_receipts AS r
                USING (account_id,project_id,application_id,environment_id,operation_id)
                WHERE (a.account_id,a.project_id,a.application_id,a.environment_id)=($1,$2,$3,$4)
                AND r.revision=1`, legacy.args()...).Scan(&operation)
		})
		if err != nil || operation != "legacy-operation" {
			t.Fatalf("downgraded audit linkage %q: %v", operation, err)
		}
		if events, err := repo.ListAuditEvents(t.Context(), legacy, nil, 10); err == nil || events != nil {
			t.Fatal("the current reader returned a partial page on a downgraded schema")
		}
		if err := Migrate(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		events, err := repo.ListAuditEvents(t.Context(), legacy, nil, 10)
		if err != nil || len(events) != 1 || events[0].OperationID != operation || events[0].AssignmentGeneration != nil {
			t.Fatalf("prior audit is unavailable after reapplying migrations: %v (%v)", events, err)
		}
		checkCount(t, project, "controller-a", 0)
		if err := Rollback(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("signed_barrier_activation_and_replay", func(t *testing.T) {
		if err := Migrate(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		reservationFixtureExec(t, admin, `
			INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
			VALUES ('fixture-account','assignment-project','assignment-app','assignment-app',true);
			INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
			VALUES ('fixture-account','assignment-project','assignment-app','assignment-env-43','assignment-env-43',true);`)
		address := target(43)
		firstAssignment := assignmentFixtureRequest(address, "controller-b", "barrier-assignment", 0)
		pending := assign(t, firstAssignment, 1)
		before, err := repo.ReadAssignment(t.Context(), address)
		if err != nil || before.Latest == nil || before.Latest.RequestedBoundary.Before(pending.CommittedAt) ||
			!before.Latest.RequestedBoundary.Equal(before.Latest.RequestedBoundary.Truncate(time.Millisecond)) {
			t.Fatalf("request boundary was not captured at millisecond precision: %+v (%v)", before, err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.assignment_generations
			WHERE environment_id = 'assignment-env-43' AND generation = 1 AND requested_boundary IS NOT NULL`)
		reservationFixtureExec(t, admin, `UPDATE iori.assignment_generations
			SET requested_boundary = requested_at + interval '123 milliseconds' WHERE environment_id = 'assignment-env-43'`)
		request := barrierFixtureRequest(firstAssignment, pending)
		reject := func(input BarrierRequest, want error) {
			t.Helper()
			if got, err := repo.ActivateAssignment(t.Context(), input); got != nil || !errors.Is(err, want) {
				t.Fatalf("want %v, got %+v (%v)", want, got, err)
			}
		}
		if got, err := repo.FindBarrierReceipt(t.Context(), request); got != nil || err != nil {
			t.Fatalf("pending generation unexpectedly has a receipt: %+v (%v)", got, err)
		}
		incomplete := request
		incomplete.Evidence = incomplete.Evidence[:1]
		reject(incomplete, ErrBarrierMismatch)
		stale := request
		stale.ExpectedRevision++
		reject(stale, ErrBarrierMismatch)
		wrongOwner := request
		wrongOwner.ControllerSubjectID = "controller-a"
		wrongOwner.Receipt.SubjectID = "service_account:controller-a"
		reject(wrongOwner, ErrNotFound)
		beforeRequested := request
		beforeRequested.ObservedAt = pending.CommittedAt.Add(122 * time.Millisecond)
		reject(beforeRequested, ErrBarrierEvidenceInvalid)
		subMillisecond := request
		subMillisecond.ObservedAt = request.ObservedAt.Add(time.Nanosecond)
		reject(subMillisecond, ErrBarrierEvidenceInvalid)

		badAudit := request
		badAudit.RequestID = ""
		_, err = repo.ActivateAssignment(t.Context(), badAudit)
		assertReservationSQLState(t, err, "23514")
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.assignment_activations WHERE environment_id = 'assignment-env-43'`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.fence_proofs`)

		accepted, err := repo.ActivateAssignment(t.Context(), request)
		if err != nil || accepted == nil || accepted.ID != request.Receipt.ID || accepted.AssignmentGeneration != 1 ||
			accepted.RPC != ReportAssignmentBarrierRPC || accepted.Result != ResultActivated {
			t.Fatalf("barrier activation failed: %+v (%v)", accepted, err)
		}
		state, err := repo.ReadAssignment(t.Context(), address)
		if err != nil || state.Active == nil || state.Active.Generation != 1 || state.Active.ActivatedAt == nil ||
			!state.Active.ActivatedAt.Equal(accepted.CommittedAt) || state.Active.ActivatedBoundary == nil ||
			!state.Active.ActivatedBoundary.Truncate(time.Second).Equal(accepted.CommittedAt) ||
			!state.Active.ActivatedBoundary.Equal(state.Active.ActivatedBoundary.Truncate(time.Millisecond)) {
			t.Fatalf("activation and receipt disagree: %+v (%v)", state, err)
		}
		scope, err := repo.LocateReceipt(t.Context(), accepted.ID)
		if err != nil || scope == nil || scope.Audience != PrivateAudience {
			t.Fatalf("wrong receipt audience: %+v (%v)", scope, err)
		}
		if got, err := repo.GetReceipt(t.Context(), accepted.ID); got != nil || err != nil {
			t.Fatalf("public receipt lookup disclosed the barrier: %+v (%v)", got, err)
		}
		if got, err := repo.GetBarrierReceipt(t.Context(), address, accepted.ID, "controller-b", address.AccountID); err != nil || got == nil ||
			got.ID != accepted.ID || !got.CommittedAt.Equal(accepted.CommittedAt) {
			t.Fatalf("private receipt lookup failed: %+v (%v)", got, err)
		}
		alias := request
		alias.Receipt.Key = "barrier-alias"
		alias.Receipt.ID = "ignored-id-on-replay"
		alias.Evidence = nil
		replayed, err := repo.FindBarrierReceipt(t.Context(), alias)
		if err != nil || replayed == nil || replayed.ID != accepted.ID || !replayed.CommittedAt.Equal(accepted.CommittedAt) {
			t.Fatalf("alias did not recover the original receipt: %+v (%v)", replayed, err)
		}
		alias.Receipt.RequestHash = make([]byte, sha256.Size)
		alias.Generation++
		if got, err := repo.FindBarrierReceipt(t.Context(), alias); got != nil || !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("changed alias did not conflict: %+v (%v)", got, err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.barrier_receipt_keys`)
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.fence_proofs`)
		var observedNanos int
		if err := admin.QueryRow(t.Context(), `SELECT (evidence->>'observedNanos')::integer
			FROM iori.assignment_activations WHERE operation_id = $1`, accepted.ID).Scan(&observedNanos); err != nil ||
			observedNanos != request.ObservedAt.Nanosecond() {
			t.Fatalf("archived observation precision changed: %d (%v)", observedNanos, err)
		}
		events, err := repo.ListAuditEvents(t.Context(), address, nil, 10)
		if err != nil || len(events) != 2 {
			t.Fatalf("expected only the assignment and activation audit events: %+v (%v)", events, err)
		}
		index := slices.IndexFunc(events, func(event AuditEvent) bool { return event.OperationID == accepted.ID })
		if index < 0 || events[index].AssignmentGeneration == nil || *events[index].AssignmentGeneration != 1 ||
			events[index].Result != ResultActivated || events[index].RequestID != request.RequestID {
			t.Fatalf("private activation audit event is missing or incorrect: %+v", events)
		}

		assertReservationSQLState(t, Rollback(t.Context(), admin), "0A000")
		if got, err := repo.GetBarrierReceipt(t.Context(), address, accepted.ID, "controller-b", address.AccountID); err != nil ||
			got == nil || got.ID != accepted.ID || !got.CommittedAt.Equal(accepted.CommittedAt) {
			t.Fatalf("rollback refusal changed the accepted receipt: %+v (%v)", got, err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.barrier_receipt_keys`)
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.fence_proofs`)

		nextAssignment := assignmentFixtureRequest(address, "controller-b", "next-barrier-assignment", 1)
		next := barrierFixtureRequest(nextAssignment, assign(t, nextAssignment, 2))
		if got, err := repo.GetBarrierReceipt(t.Context(), address, accepted.ID, "controller-b", address.AccountID); got != nil || err != nil {
			t.Fatalf("superseded generation disclosed a receipt: %+v (%v)", got, err)
		}
		if got, err := repo.FindBarrierReceipt(t.Context(), request); got != nil || !errors.Is(err, ErrBarrierMismatch) {
			t.Fatalf("superseded generation replay returned %+v (%v)", got, err)
		}
		reject(next, ErrBarrierEvidenceInvalid)
		for index := range next.Evidence {
			next.Evidence[index].ClaimsDigest = request.Evidence[index].ClaimsDigest
		}
		reject(next, ErrBarrierEvidenceInvalid)
		state, err = repo.ReadAssignment(t.Context(), address)
		if err != nil || state.Latest == nil || state.Latest.Generation != 2 || state.Latest.ActivatedAt != nil ||
			state.Active == nil || state.Active.Generation != 1 {
			t.Fatalf("reused proof activated the next generation: %+v (%v)", state, err)
		}
	})
}

func assignmentFixtureRequest(address Address, subject, key string, base int64) AssignmentRequest {
	targets := []FenceTarget{{Kind: "jobs", TargetID: "fixture-owner-Job"}, {Kind: "workloads", TargetID: "fixture-owner-workload"}}
	encoded, _ := json.Marshal(targets)
	planHash := sha256.Sum256(encoded)
	requestHash := sha256.Sum256([]byte(key))
	return AssignmentRequest{
		Receipt: Receipt{ID: "operation-" + key, Key: key, SubjectID: "fixture-user", SubjectKind: "user", ClientID: "fixture-client",
			Address: address, RequestHash: requestHash[:], RuleVersion: 1},
		RequestID: "request-" + key, ControllerSubjectID: subject, ExpectedGeneration: base, Targets: targets,
		TargetsDigest: fmt.Sprintf("sha256:%x", planHash),
	}
}

func barrierFixtureRequest(assignment AssignmentRequest, pending *Receipt) BarrierRequest {
	key := assignment.Receipt.Key + "-report"
	requestHash := sha256.Sum256([]byte(key))
	observed := time.Now().UTC().Add(time.Second).Truncate(time.Millisecond)
	issued := observed.Truncate(time.Second)
	proofs := make([]BarrierEvidence, len(assignment.Targets))
	for index, target := range assignment.Targets {
		proofs[index] = BarrierEvidence{
			Kind: target.Kind, TargetID: target.TargetID, Mechanism: "fenced_at_owner", EvidenceRef: "fixture-readback",
			Issuer: "fixture-issuer", KeyID: "fixture-owner-key", JTI: fmt.Sprintf("00000000-0000-4000-8000-%012d", index),
			ClaimsDigest: sha256.Sum256([]byte(key + target.TargetID)), Attestation: "fixture-attestation-verified-by-service",
			IssuedAt: issued, ExpiresAt: issued.Add(time.Minute),
		}
	}
	return BarrierRequest{
		Receipt: Receipt{ID: "operation-" + key, Key: key, SubjectID: "service_account:" + assignment.ControllerSubjectID,
			SubjectKind: "service_account", ClientID: "fixture-client", Address: pending.Address, RequestHash: requestHash[:], RuleVersion: 1},
		RequestID: "request-" + key, ControllerSubjectID: assignment.ControllerSubjectID, Generation: pending.AssignmentGeneration,
		TargetsDigest: assignment.TargetsDigest, ObservedAt: observed, Evidence: proofs,
	}
}
