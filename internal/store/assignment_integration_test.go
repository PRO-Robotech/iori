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
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_w4_store_runtime`)
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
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

		// A privileged fixture represents a committed prior barrier. The runtime cannot write one.
		reservationFixtureExec(t, admin, `
			INSERT INTO iori.assignment_activations (account_id, project_id, application_id, environment_id, generation, activated_at, base_revision, evidence)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment',1,clock_timestamp(),1,'{"fixture":true}');
			UPDATE iori.assignment_heads SET active_generation = 1 WHERE environment_id = 'legacy-environment';`)
		checkCount(t, legacy, "controller-a", 1)
		transfer := assignmentFixtureRequest(legacy, "controller-b", "legacy-transfer", 1)
		transfer.ExpectedRevision = 1
		assign(t, transfer, 2)
		state, err := repo.ReadAssignment(t.Context(), legacy)
		if err != nil || state.Active == nil || state.Active.Generation != 1 || state.Active.ActivatedAt == nil ||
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

	t.Run("down_removes_only_assignment_artifacts", func(t *testing.T) {
		tx, err := admin.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		const version = 20261128050000
		if err := (migration{version, assignmentSQL}).run(t.Context(), tx, true); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), `DELETE FROM iori.schema_migrations WHERE version = $1`, int64(version)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.audit_events WHERE operation_id = 'legacy-operation'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.operation_receipts WHERE operation_id = 'legacy-operation' AND revision = 1`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.operation_receipts WHERE result = 'requested'`)
		events, err := repo.ListAuditEvents(t.Context(), legacy, nil, 10)
		if err != nil || len(events) != 1 || events[0].OperationID != "legacy-operation" || events[0].AssignmentGeneration != nil {
			t.Fatalf("prior audit is unavailable after downgrade: %v (%v)", events, err)
		}
		if err := Migrate(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		checkCount(t, project, "controller-a", 0)
		if err := Rollback(t.Context(), admin); err != nil {
			t.Fatal(err)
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
