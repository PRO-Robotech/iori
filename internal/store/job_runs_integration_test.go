// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestW3StoreJobRuns(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_job_runs_runtime", "iori_job_runs_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_job_runs_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_job_runs_test`); err != nil {
			t.Errorf("remove Job run fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_job_runs_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_job_runs_runtime`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_job_runs_runtime`); err != nil {
			t.Errorf("remove Job run fixture role: %v", err)
		}
	})
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}

	reservationFixtureExec(t, admin, `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, confirmed)
		SELECT 'fixture-account','legacy-project','legacy-app',id,id,true
		FROM unnest(ARRAY['job-env', 'other-job-env', 'job-rules-env', 'orders-env']) AS ids(id)`)
	target := Address{"fixture-account", "legacy-project", "legacy-app", "job-env"}
	other := Address{target.AccountID, target.ProjectID, target.ApplicationID, "other-job-env"}
	rules := Address{target.AccountID, target.ProjectID, target.ApplicationID, "job-rules-env"}
	down := func(t *testing.T) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		tx, err := admin.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		for _, m := range slices.Backward(migrations) {
			if m.version < 20261128090000 {
				break
			}
			if err := m.run(ctx, tx, true); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM iori.schema_migrations WHERE version = $1`, m.version); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}
	replace := func(t *testing.T, address Address, base int64, key, requestID string, snapshot *Snapshot) (*Receipt, error) {
		t.Helper()
		digest := sha256.Sum256(snapshot.Spec)
		return repo.Replace(t.Context(), ReplaceRequest{
			Address: address, ExpectedPlatforms: []string{"linux/amd64"}, SubjectID: "fixture-user", SubjectKind: "user",
			ClientID: "fixture-client", Key: key, OperationID: "operation-" + key, RequestID: requestID,
		}, func(_ *Snapshot, old *Receipt) (Decision, error) {
			if old != nil {
				if !bytes.Equal(old.RequestHash, digest[:]) {
					return Decision{}, errors.New("fixture replay did not match the first request")
				}
				return Decision{}, nil
			}
			return Decision{ExpectedRevision: base, Snapshot: snapshot, RequestHash: digest[:], RuleVersion: snapshot.NormalizationVersion}, nil
		})
	}
	saveFixture := func(t *testing.T, address Address, base int64, key string, snapshot *Snapshot, result string) *Receipt {
		t.Helper()
		receipt, err := replace(t, address, base, key, "request-"+key, snapshot)
		if err != nil || receipt == nil || receipt.Result != result {
			t.Fatalf("want %s, got %+v (%v)", result, receipt, err)
		}
		return receipt
	}
	reject := func(t *testing.T, base int64, key string, snapshot *Snapshot) {
		t.Helper()
		receipt, err := replace(t, target, base, key, "request-"+key, snapshot)
		var conflict *RunKeyConflictError
		if receipt != nil || !errors.As(err, &conflict) || conflict.ComponentID != "migrate" || err.Error() != "job run key conflict" {
			t.Fatalf("want safe Job conflict for migrate, got %+v (%v)", receipt, err)
		}
	}
	type runRow struct {
		key, digest    string
		first, retired int64
	}
	assertRuns := func(t *testing.T, address Address, component string, want ...runRow) {
		t.Helper()
		rows, err := admin.Query(t.Context(), `SELECT run_key, definition_digest, first_revision, COALESCE(retired_at_revision,0)
			FROM iori.job_runs WHERE environment_id = $1 AND component_id = $2 ORDER BY run_key`,
			address.EnvironmentID, component)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (runRow, error) {
			var run runRow
			err := row.Scan(&run.key, &run.digest, &run.first, &run.retired)
			return run, err
		})
		if err != nil || !slices.Equal(want, actual) {
			t.Fatalf("want Job runs %+v, got %+v (%v)", want, actual, err)
		}
	}
	assertState := func(t *testing.T, head, revisions, receipts, audits int64) {
		t.Helper()
		want := [4]int64{head, revisions, receipts, audits}
		var actual [4]int64
		err := admin.QueryRow(t.Context(), `SELECT
			COALESCE((SELECT revision FROM iori.spec_heads WHERE environment_id = 'job-env'),0),
			(SELECT count(*) FROM iori.spec_revisions WHERE environment_id = 'job-env'),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id = 'job-env'),
			(SELECT count(*) FROM iori.audit_events WHERE environment_id = 'job-env')`).Scan(&actual[0], &actual[1], &actual[2], &actual[3])
		if err != nil || actual != want {
			t.Fatalf("want head, revisions, receipts and audit %v, got %v (%v)", want, actual, err)
		}
	}

	job := func(component, key, command string) *ioriv1.ComponentSpec {
		return &ioriv1.ComponentSpec{
			ComponentId: component, Kind: "job", Image: jobRunsFixtureImage, RunKey: proto.String(key),
			Command: &ioriv1.StringValues{Values: []string{command}},
		}
	}
	original := jobRunsFixtureSnapshot(t, spec.Version3, 1, job("migrate", "J1", "upgrade"))
	t.Run("clean_round_trip_and_upgrade_refuses_untracked_history", func(t *testing.T) {
		for _, relation := range []string{
			"iori.spec_revisions", "iori.operation_receipts", "iori.environments",
			"iori.assignment_generations", "iori.assignment_activations", "iori.environment_deletion_intents",
			"iori.managed_https_issuers", "iori.cnpg_kind_writer_fences", "iori.cnpg_kind_writer_guards",
			"iori.database_enrollment_witnesses", "iori.cnpg_kind_create_audit",
			"iori.cnpg_kind_qualification_captures", "iori.database_publication_activations",
		} {
			reader, err := admin.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reader.Exec(t.Context(), `LOCK TABLE `+relation+` IN ACCESS SHARE MODE`); err != nil {
				_ = reader.Rollback(t.Context())
				t.Fatal(err)
			}
			blocked := down(t)
			if err := reader.Rollback(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertReservationSQLState(t, blocked, "55P03")
		}
		if err := down(t); err != nil {
			t.Fatalf("roll back clean migration: %v", err)
		}
		// This fixture exercises the Job migration guard on the old schema.
		// The full Replace path also requires the current trusted-build catalog.
		var receipt *Receipt
		request := ReplaceRequest{Address: target, ExpectedPlatforms: []string{"linux/amd64"},
			SubjectID: "fixture-user", SubjectKind: "user", ClientID: "fixture-client", OwnerAccountID: target.AccountID,
			Key: "before-upgrade", OperationID: "operation-before-upgrade", RequestID: "request-before-upgrade"}
		err := repo.protected(t.Context(), target, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			if _, err := tx.Exec(t.Context(), `SELECT confirmed FROM iori.lock_environment($1, $2, $3, $4)`, target.args()...); err != nil {
				return false, err
			}
			current, err := readCurrent(t.Context(), tx, target)
			if err != nil {
				return false, err
			}
			hash := sha256.Sum256(original.Spec)
			receipt, err = save(t.Context(), tx, request, current, Decision{Snapshot: original, RequestHash: hash[:], RuleVersion: spec.Version3})
			return true, err
		})
		if receipt != nil || err == nil || err.Error() != "job run migration is required" {
			t.Fatalf("unmigrated database accepted version 3: %+v (%v)", receipt, err)
		}
		assertState(t, 0, 0, 0, 0)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.audit_events WHERE operation_id = 'legacy-operation'`)
		reservationFixtureExec(t, admin, `UPDATE iori.spec_revisions
			SET spec = '{"components":[{"componentId":"migrate","kind":"job","runKey":"J0"}]}'
			WHERE environment_id = 'legacy-environment'`)
		assertReservationSQLState(t, Migrate(t.Context(), admin), "0A000")
		reservationFixtureExec(t, admin, `UPDATE iori.spec_revisions SET spec = '{}'
			WHERE environment_id = 'legacy-environment'`)
		if err := Migrate(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("version_3_noop_receipt_blocks_downgrade", func(t *testing.T) {
		v2 := jobRunsFixtureSnapshot(t, spec.Version2, 1)
		v2Changed := jobRunsFixtureSnapshot(t, spec.Version2, 2)
		v3 := jobRunsFixtureSnapshot(t, spec.Version3, 2)
		saveFixture(t, rules, 0, "rules-v2", v2, ResultSaved)
		saveFixture(t, rules, 1, "rules-v2-changed", v2Changed, ResultSaved)
		receipt := saveFixture(t, rules, 2, "rules-v3", v3, ResultAlreadyCurrent)
		if receipt.Revision != 2 {
			t.Fatalf("no-op created a new revision: %+v", receipt)
		}
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.job_runs`)
		assertReservationSQLState(t, down(t), "0A000")
	})

	t.Run("immutable_definition_replacement_and_atomic_receipts", func(t *testing.T) {
		incomplete := *original
		incomplete.ComponentFingerprints = map[string]string{}
		receipt, err := replace(t, target, 0, "missing-fingerprint", "request-missing-fingerprint", &incomplete)
		if receipt != nil {
			t.Fatalf("incomplete Job received a receipt: %+v", receipt)
		}
		assertReservationSQLState(t, err, "23514")
		assertState(t, 0, 0, 0, 0)
		first := saveFixture(t, target, 0, "first", original, ResultSaved)
		j1 := runRow{"J1", original.ComponentFingerprints["migrate"], 1, 0}
		webChanged := jobRunsFixtureSnapshot(t, spec.Version3, 2, job("migrate", "J1", "upgrade"))
		saveFixture(t, target, 1, "web", webChanged, ResultSaved)
		assertRuns(t, target, "migrate", j1)
		reject(t, 2, "mutate", jobRunsFixtureSnapshot(t, spec.Version3, 2, job("migrate", "J1", "different")))
		assertState(t, 2, 2, 2, 2)

		next := jobRunsFixtureSnapshot(t, spec.Version3, 2, job("migrate", "J2", "different"))
		receipt, err = replace(t, target, 2, "second", "", next)
		if receipt != nil {
			t.Fatalf("audit failure received a receipt: %+v", receipt)
		}
		assertReservationSQLState(t, err, "23514")
		assertState(t, 2, 2, 2, 2)
		assertRuns(t, target, "migrate", j1)
		saveFixture(t, target, 2, "second", next, ResultSaved)
		j1.retired = 3
		assertRuns(t, target, "migrate", j1, runRow{"J2", next.ComponentFingerprints["migrate"], 3, 0})
		replayed := saveFixture(t, target, 0, "first", original, ResultSaved)
		if first.ID != replayed.ID || first.Revision != replayed.Revision || !first.CommittedAt.Equal(replayed.CommittedAt) {
			t.Fatalf("retired key did not replay its immutable receipt: first=%+v replay=%+v", first, replayed)
		}
		reject(t, 3, "restore-superseded", original)
		assertState(t, 3, 3, 3, 3)
	})

	t.Run("one_cas_winner_and_no_rule_downgrade", func(t *testing.T) {
		start := make(chan struct{})
		type attempt struct {
			key      string
			snapshot *Snapshot
			receipt  *Receipt
			err      error
		}
		results := make(chan attempt, 2)
		for _, key := range []string{"J3", "J4"} {
			snapshot := jobRunsFixtureSnapshot(t, spec.Version3, 2, job("migrate", key, "upgrade"))
			go func() {
				<-start
				receipt, err := replace(t, target, 3, "race-"+key, "request-race-"+key, snapshot)
				results <- attempt{key, snapshot, receipt, err}
			}()
		}
		close(start)
		winner, loser := <-results, <-results
		if winner.err != nil {
			winner, loser = loser, winner
		}
		if winner.err != nil || winner.receipt == nil || winner.receipt.Revision != 4 ||
			loser.receipt != nil || !errors.Is(loser.err, ErrRevisionConflict) {
			t.Fatalf("want one revision and one CAS conflict, got %+v and %+v", winner, loser)
		}
		var count int
		err := admin.QueryRow(t.Context(), `SELECT count(*) FROM iori.job_runs WHERE environment_id = $1 AND run_key = $2`,
			target.EnvironmentID, loser.key).Scan(&count)
		if err != nil || count != 0 {
			t.Fatalf("CAS loser left %d Job runs (%v)", count, err)
		}
		assertState(t, 4, 4, 4, 4)

		// The old writer has a fresh CAS base but cannot rewrite the v3 head.
		previousRules := jobRunsFixtureSnapshot(t, spec.Version2, 1, jobRunsFixtureWeb("migrate", 1))
		receipt, err := replace(t, target, 4, "previous-rules", "request-previous-rules", previousRules)
		var pgErr *pgconn.PgError
		if receipt != nil || !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "spec_rule_downgrade" {
			t.Fatalf("want database rule downgrade refusal, got %+v (%v)", receipt, err)
		}
		assertState(t, 4, 4, 4, 4)
		var active runRow
		err = admin.QueryRow(t.Context(), `SELECT run_key, definition_digest, first_revision
			FROM iori.job_runs WHERE environment_id = $1 AND component_id = 'migrate' AND retired_at_revision IS NULL`,
			target.EnvironmentID).Scan(&active.key, &active.digest, &active.first)
		want := runRow{winner.key, winner.snapshot.ComponentFingerprints["migrate"], 4, 0}
		if err != nil || active != want {
			t.Fatalf("want unchanged active Job %+v, got %+v (%v)", want, active, err)
		}

		kindChanged := jobRunsFixtureSnapshot(t, spec.Version3, 1, jobRunsFixtureWeb("migrate", 1))
		saveFixture(t, target, 4, "change-kind", kindChanged, ResultSaved)
		reject(t, 5, "restore-after-kind-change", winner.snapshot)
		saveFixture(t, target, 5, "new-after-kind-change", loser.snapshot, ResultSaved)
		saveFixture(t, target, 6, "remove-job", jobRunsFixtureSnapshot(t, spec.Version3, 2), ResultSaved)
		reject(t, 7, "restore-after-removal", loser.snapshot)
		assertState(t, 7, 7, 7, 7)

		for key, want := range map[string]int64{winner.key: 5, loser.key: 7, "J2": 4} {
			var retired int64
			err := admin.QueryRow(t.Context(), `SELECT retired_at_revision FROM iori.job_runs
				WHERE environment_id = $1 AND run_key = $2`, target.EnvironmentID, key).Scan(&retired)
			if err != nil || retired != want {
				t.Fatalf("want key %s retired at %d, got %d (%v)", key, want, retired, err)
			}
		}
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.job_runs WHERE retired_at_revision IS NULL`)
		assertReservationSQLState(t, down(t), "0A000")
	})

	t.Run("keys_are_scoped_and_the_ledger_is_owner_only", func(t *testing.T) {
		candidate := jobRunsFixtureSnapshot(t, spec.Version3, 1, job("migrate", "J1", "other"), job("seed", "J1", "seed"))
		saveFixture(t, other, 0, "other-env", candidate, ResultSaved)
		for _, component := range []string{"migrate", "seed"} {
			assertRuns(t, other, component, runRow{"J1", candidate.ComponentFingerprints[component], 1, 0})
		}
		for _, query := range []string{
			`SELECT * FROM iori.job_runs`,
			`UPDATE iori.job_runs SET retired_at_revision = NULL`,
			`DELETE FROM iori.job_runs`,
			`SELECT iori.track_job_runs()`,
		} {
			tx, err := runtime.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(t.Context(), `SELECT set_config('iori.account_id',$1,true), set_config('iori.project_id',$2,true)`,
				other.AccountID, other.ProjectID); err != nil {
				_ = tx.Rollback(t.Context())
				t.Fatal(err)
			}
			_, err = tx.Exec(t.Context(), query)
			_ = tx.Rollback(t.Context())
			assertReservationSQLState(t, err, "42501")
		}
	})

	t.Run("database_orders_survive_a_fresh_legacy_write", func(t *testing.T) {
		address := Address{target.AccountID, target.ProjectID, target.ApplicationID, "orders-env"}
		orderSpec := func(ids ...string) *Snapshot {
			declaration := &ioriv1.ApplicationSpec{SchemaVersion: "2", Components: []*ioriv1.ComponentSpec{jobRunsFixtureWeb("web", 1)}}
			for _, id := range ids {
				declaration.DatabaseRequests = append(declaration.DatabaseRequests, &ioriv1.DatabaseRequest{
					Id: id, Class: spec.DatabaseClassPostgresSmall,
				})
			}
			normalized, err := spec.NormalizeV1(declaration, spec.Version4)
			if err != nil {
				t.Fatal(err)
			}
			return &Snapshot{Spec: normalized.JSON, Digest: normalized.Digest, ComponentFingerprints: normalized.ComponentFingerprints,
				NormalizationVersion: spec.Version4}
		}
		saveFixture(t, address, 0, "orders-first", orderSpec("primary"), ResultSaved)
		saveFixture(t, address, 1, "orders-appended", orderSpec("primary", "reporting"), ResultSaved)
		for _, test := range []struct {
			key      string
			base     int64
			snapshot *Snapshot
			want     error
		}{
			{"orders-stale", 1, orderSpec("primary", "other"), ErrRevisionConflict},
			{"orders-omitted", 2, orderSpec("reporting"), ErrDatabaseRequestsImmutable},
			{"orders-legacy", 2, jobRunsFixtureSnapshot(t, spec.Version3, 2), ErrDatabaseRequestsImmutable},
		} {
			receipt, err := replace(t, address, test.base, test.key, "request-"+test.key, test.snapshot)
			if receipt != nil || !errors.Is(err, test.want) {
				t.Fatalf("%s: want %v, got %+v (%v)", test.key, test.want, receipt, err)
			}
		}
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.spec_revisions WHERE environment_id = 'orders-env'`)
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.operation_receipts WHERE environment_id = 'orders-env'`)
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.audit_events WHERE environment_id = 'orders-env'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.spec_heads WHERE environment_id = 'orders-env' AND revision = 2`)
	})

	t.Run("first_job_and_initial_workload_placement_are_mutually_exclusive", func(t *testing.T) {
		newTarget := func(t *testing.T, name string) Address {
			t.Helper()
			address := Address{target.AccountID, target.ProjectID, target.ApplicationID, name}
			if _, err := admin.Exec(t.Context(), `INSERT INTO iori.environments
				(account_id, project_id, application_id, environment_id, name, confirmed)
				VALUES ($1,$2,$3,$4,$4,true)`, address.args()...); err != nil {
				t.Fatal(err)
			}
			return address
		}
		snapshot := func(t *testing.T, component *ioriv1.ComponentSpec) *Snapshot {
			t.Helper()
			normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{
				SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{component},
			}, spec.Version3)
			if err != nil {
				t.Fatal(err)
			}
			return &Snapshot{NormalizationVersion: spec.Version3, Digest: normalized.Digest, Spec: normalized.JSON,
				ComponentFingerprints: normalized.ComponentFingerprints}
		}
		workloadAssignment := func(address Address, home string) AssignmentRequest {
			request := assignmentFixtureRequest(address, "installation-controller", address.EnvironmentID+"-workload", 0)
			request.InitialWorkloadPlacement = true
			request.ControllerHomeAccountID = home
			request.Targets, request.TargetsDigest, _ = CanonicalFenceTargets([]FenceTarget{{Kind: "workloads", TargetID: "initial-workload"}})
			return request
		}
		assertCounts := func(t *testing.T, address Address, want [5]int) {
			t.Helper()
			var counts [5]int
			err := admin.QueryRow(t.Context(), `SELECT
				(SELECT count(*) FROM iori.spec_heads WHERE environment_id=$1),
				(SELECT count(*) FROM iori.spec_revisions WHERE environment_id=$1),
				(SELECT count(*) FROM iori.job_runs WHERE environment_id=$1),
				(SELECT count(*) FROM iori.operation_receipts WHERE environment_id=$1),
				(SELECT count(*) FROM iori.audit_events WHERE environment_id=$1)`,
				address.EnvironmentID).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4])
			if err != nil || counts != want {
				t.Fatalf("head, revisions, runs, receipts and audit for %s = %v, want %v: %v", address.EnvironmentID, counts, want, err)
			}
		}
		const home = "installation-home"
		ordinary := job("task", "confirmed", "run")
		migration := proto.CloneOf(ordinary)
		migration.DatabaseMigration = &ioriv1.JobDatabaseMigration{
			EnvironmentId: "ien-0123456789abcdefg", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567",
		}
		worker := &ioriv1.ComponentSpec{ComponentId: "task", Kind: "worker", Image: jobRunsFixtureImage}
		for _, test := range []struct {
			name      string
			component *ioriv1.ComponentSpec
			placement string
			conflict  bool
		}{
			{"ordinary-job", ordinary, "installation", true},
			{"migration-job", migration, "installation", true},
			{"worker", worker, "installation", false},
			{"web", jobRunsFixtureWeb("task", 1), "installation", false},
			{"existing-plan", ordinary, "generic", false},
			{"home-plan", ordinary, "home", false},
		} {
			t.Run(test.name, func(t *testing.T) {
				address := newTarget(t, "placement-"+test.name)
				candidate := snapshot(t, test.component)
				state, err := repo.ReadAssignment(t.Context(), address)
				if err != nil || state.Current != nil || state.Latest != nil {
					t.Fatalf("first writer must start from a fresh empty Environment: %+v (%v)", state, err)
				}
				request := workloadAssignment(address, home)
				switch test.placement {
				case "generic":
					request = assignmentFixtureRequest(address, "external-controller", address.EnvironmentID+"-generic", 0)
				case "home":
					request = workloadAssignment(address, "")
				}
				if receipt, err := repo.RequestAssignment(t.Context(), request); err != nil || receipt.AssignmentGeneration != 1 {
					t.Fatalf("place controller between original read and declaration write: %+v (%v)", receipt, err)
				}
				key := address.EnvironmentID + "-write"
				if test.conflict {
					if receipt, err := replace(t, address, 0, key, "request-"+key, candidate); receipt != nil || !errors.Is(err, ErrAssignmentConflict) {
						t.Fatalf("first Job after workload placement = %+v (%v)", receipt, err)
					}
					assertCounts(t, address, [5]int{0, 0, 0, 1, 1})
					return
				}
				saveFixture(t, address, 0, key, candidate, ResultSaved)
			})
		}

		t.Run("job_commits_first_and_receipt_replays_after_assignment", func(t *testing.T) {
			address := newTarget(t, "placement-job-first")
			stale := workloadAssignment(address, home)
			candidate := snapshot(t, ordinary)
			saved := saveFixture(t, address, 0, "placement-job-first-write", candidate, ResultSaved)
			if receipt, err := repo.RequestAssignment(t.Context(), stale); receipt != nil || !errors.Is(err, ErrRevisionConflict) {
				t.Fatalf("stale workload assignment after first Job = %+v (%v)", receipt, err)
			}
			request := assignmentFixtureRequest(address, "installation-controller", "placement-job-first-assign", 0)
			request.ExpectedRevision, request.ExpectedSpecDigest = 1, candidate.Digest
			request.InitialJobComponent, request.ControllerHomeAccountID = ordinary.GetComponentId(), home
			request.Targets, request.TargetsDigest, _ = CanonicalFenceTargets([]FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
			if receipt, err := repo.RequestAssignment(t.Context(), request); err != nil || receipt.AssignmentGeneration != 1 {
				t.Fatalf("first Job placement = %+v (%v)", receipt, err)
			}
			replayed := saveFixture(t, address, 0, "placement-job-first-write", candidate, ResultSaved)
			if replayed.ID != saved.ID || replayed.Revision != saved.Revision || !replayed.CommittedAt.Equal(saved.CommittedAt) {
				t.Fatalf("placement changed first receipt: saved=%+v replayed=%+v", saved, replayed)
			}
			assertCounts(t, address, [5]int{1, 1, 1, 2, 2})
		})
	})
}

const jobRunsFixtureImage = "registry.example/fixture@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func jobRunsFixtureWeb(id string, replicas int32) *ioriv1.ComponentSpec {
	return &ioriv1.ComponentSpec{
		ComponentId: id, Kind: "web", Image: jobRunsFixtureImage, Replicas: proto.Int32(replicas), ContainerPort: proto.Int32(8080),
		ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080},
	}
}

func jobRunsFixtureSnapshot(t *testing.T, version int64, replicas int32, extra ...*ioriv1.ComponentSpec) *Snapshot {
	t.Helper()
	components := append([]*ioriv1.ComponentSpec{jobRunsFixtureWeb("web", replicas)}, extra...)
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: components}, version)
	if err != nil {
		t.Fatalf("normalize Job fixture: %v", err)
	}
	return &Snapshot{
		NormalizationVersion: version, Digest: normalized.Digest, Spec: normalized.JSON,
		ComponentFingerprints: normalized.ComponentFingerprints,
	}
}
