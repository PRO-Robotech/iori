// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestJobActivationDoesNotObserveBeforePlacementAdmission(t *testing.T) {
	publisher := JobActivationPostgres{timeout: time.Second,
		coverage: func(context.Context, string, kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
			t.Fatal("denied placement reached the admission observer")
			return kubeobserve.JobAdmissionSnapshot{}, ErrUnavailable
		},
	}
	confirm := func(context.Context, kubeobserve.JobAdmissionActivation) (JobActivationPlan, error) {
		t.Fatal("denied placement reached activation authorization")
		return JobActivationPlan{}, ErrUnavailable
	}
	admissions := 0
	admit := func(context.Context) error {
		admissions++
		return ErrDenied
	}
	const namespace, uid = "acc0123456789abcdefg", "10000000-0000-4000-8000-000000000001"
	got, err := publisher.Activate(t.Context(), namespace, uid, admit, confirm)
	if got != (JobActivationReceipt{}) || !errors.Is(err, ErrDenied) || admissions != 1 {
		t.Fatalf("activation passed a denied placement: receipt=%+v admissions=%d err=%v", got, admissions, err)
	}
	got, err = publisher.Activate(t.Context(), namespace, uid, nil, confirm)
	if got != (JobActivationReceipt{}) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("activation accepted a missing placement check: receipt=%+v err=%v", got, err)
	}
}

func TestPostgresJobActivationUsesExactExecuteOnlyRole(t *testing.T) {
	const activationFile = "20261220060000_kind_job_activation.sql"
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires an isolated PostgreSQL 18 fixture")
	}
	ctx := t.Context()
	parse := func(login, database string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, login, database))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	cluster, err := pgx.ConnectConfig(ctx, parse("iori_dl01_admin", "postgres").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cluster.Close(context.Background()) })
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatal("the activation test requires its isolated Unix-socket PostgreSQL 18 fixture")
	}
	for _, query := range []string{
		`CREATE ROLE iori_job_ledger_runtime NOLOGIN`,
		`CREATE ROLE iori_job_plan_runtime NOLOGIN`,
		`CREATE ROLE iori_job_activation_runtime NOLOGIN`,
		`CREATE ROLE iori_job_activation LOGIN IN ROLE iori_job_activation_runtime`,
		`CREATE DATABASE iori`,
	} {
		if _, err := cluster.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, query := range []string{`DROP DATABASE iori`, `DROP ROLE iori_job_activation`,
			`DROP ROLE iori_job_activation_runtime`, `DROP ROLE iori_job_ledger_runtime`, `DROP ROLE iori_job_plan_runtime`} {
			if _, err := cluster.Exec(context.Background(), query); err != nil {
				t.Error(err)
			}
		}
	})
	admin, err := pgx.ConnectConfig(ctx, parse("iori_dl01_admin", "iori").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	for _, name := range []string{"20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql",
		"20261213020000_job_fence_dispatch.sql", "20261213030000_job_pod_attempts.sql", activationFile,
		"20261220190000_kind_job_activation_expiry.sql", "20261207020000_job_plans.sql", "20261220180000_job_migration_approvals.sql"} {
		path := "../../deploy/postgresql/" + name
		if override := os.Getenv("IORI_TEST_JOB_ACTIVATION_SQL"); name == activationFile && override != "" {
			path = override
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, string(raw), pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("install %s: %v", name, err)
		}
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_activation_runtime`); err != nil {
		t.Fatal(err)
	}
	config := parse(activationLogin, "iori")
	wal := new(postgresJobLedgerWAL)
	publisher, err := OpenJobActivationPostgres(ctx, config, wal, func(context.Context, string, kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
		t.Error("the SQL-only fixture attempted admission")
		return kubeobserve.JobAdmissionSnapshot{}, ErrDenied
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(publisher.Close)
	ordinaryCoverage, ordinaryPlan := postgresJobActivationFixture(t, admin, false)
	write := func() string {
		t.Helper()
		var result string
		err := store.WithWAL(ctx, publisher.pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			if err := checkJobActivationPostgres(ctx, tx); err != nil {
				return false, err
			}
			var err error
			result, err = writeJobPlanActivation(ctx, tx, ordinaryCoverage, ordinaryPlan)
			return true, err
		})
		if err != nil || result == "" {
			t.Fatalf("activation was not WAL-confirmed: %v", err)
		}
		return result
	}
	if first, again := write(), write(); first != again || wal.confirmed.Load() != 2 {
		t.Fatal("exact activation replay did not preserve the receipt and reconfirm WAL")
	}
	coverage, migration := postgresJobActivationFixture(t, admin, true)
	const legacy = `SELECT iori_job_ledger.activate_job_pod_admission($1,$2,$3,$4::text::uuid,$5,$6,$7::text::uuid)::text`
	var result string
	err = publisher.pool.QueryRow(ctx, legacy, coverage.InstallationID, coverage.ClusterID, coverage.Namespace,
		coverage.NamespaceUID, coverage.ProfileDigest, coverage.CreatorName, coverage.CreatorUID).Scan(&result)
	if jobActivationSQLState(err) != "42501" {
		t.Fatalf("the namespace-only procedure remained reachable by the proxy login: %v", err)
	}
	missing := migration
	missing.DecisionID, missing.ApprovalDigest, missing.ExpiresAt = "", "", time.Time{}
	if _, err := writeJobPlanActivation(ctx, publisher.pool, coverage, missing); jobActivationSQLState(err) != "23514" {
		t.Fatalf("omitting the permit activated the migration as an ordinary Job: %v", err)
	}
	extended := migration
	extended.ExpiresAt = migration.ExpiresAt.Add(time.Minute)
	if _, err := writeJobPlanActivation(ctx, publisher.pool, coverage, extended); jobActivationSQLState(err) != "23514" {
		t.Fatalf("caller extended the stored permit deadline: %v", err)
	}
	if first, err := writeJobPlanActivation(ctx, publisher.pool, coverage, migration); err != nil || first == "" {
		t.Fatalf("fresh exact migration approval did not activate: %v", err)
	}
	t.Run("expired while waiting for the native activation lock", func(t *testing.T) {
		coverage, plan := postgresJobActivationFixture(t, admin, true)
		checkJobActivationWaitsPastExpiry(t, admin, publisher.pool, coverage, plan)
	})
	if _, err := admin.Exec(ctx, `GRANT SELECT ON iori_job_ledger.pod_admission_activations TO iori_job_activation_runtime`); err != nil {
		t.Fatal(err)
	}
	if err := checkJobActivationPostgres(ctx, publisher.pool); !errors.Is(err, ErrDenied) {
		t.Fatalf("existing activation connection accepted SQL read escalation: %v", err)
	}
}

func postgresJobActivationFixture(t *testing.T, admin *pgx.Conn, migration bool) (kubeobserve.JobAdmissionActivation, JobActivationPlan) {
	t.Helper()
	address := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	scope := Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: address}
	coverage := kubeobserve.JobAdmissionActivation{InstallationID: scope.InstallationID, ClusterID: "iori-kind", Namespace: address.AccountID,
		NamespaceUID: uuid.NewString(), ProfileDigest: postgresJobTestDigest("d"),
		CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: uuid.NewString()}
	key := Key{InstallationID: scope.InstallationID, Address: address, ComponentID: "task", RunKey: uuid.NewString()}
	gate := Gate{Scope: scope, ControllerID: "sva00000000000000001", Open: true,
		Pair: Pair{Generation: 1, Revision: 1<<53 + 1, TargetsDigest: postgresJobTestDigest("c")}}
	plan := JobActivationPlan{Key: key, Gate: gate, DefinitionDigest: postgresJobTestDigest("b")}
	coordinates := []any{scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID,
		scope.OwnerID, scope.TargetID, gate.ControllerID, gate.Pair.Generation, gate.Pair.Revision, gate.Pair.TargetsDigest,
		key.ComponentID, key.RunKey, plan.DefinitionDigest}
	delivery := map[string]any{}
	profile := map[string]any{"directDelivery": delivery}
	if migration {
		plan.DecisionID, plan.ApprovalDigest = uuid.NewString(), postgresJobTestDigest("a")
		plan.ExpiresAt = time.Now().UTC().Truncate(time.Second).Add(4 * time.Second)
		receipt := json.RawMessage(`{"approval":"signed-statement","signature":"encoded-signature"}`)
		delivery["jobMigration"] = map[string]string{"decisionId": plan.DecisionID, "approvalDigest": plan.ApprovalDigest}
		profile["jobMigrationApproval"] = receipt
		const insert = `INSERT INTO iori_job_plan.migration_approvals
			(installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id, controller_id,
			assignment_generation, spec_revision, protected_targets_digest, component_id, run_key, definition_digest,
			decision_id, approval_digest, receipt, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`
		args := append(coordinates, plan.DecisionID, plan.ApprovalDigest, []byte(receipt), plan.ExpiresAt)
		if _, err := admin.Exec(t.Context(), insert, args...); err != nil {
			t.Fatal(err)
		}
	}
	template := []byte("{}")
	material, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	const insert = `INSERT INTO iori_job_plan.approved_plans
		(installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id, controller_id,
		assignment_generation, spec_revision, protected_targets_digest, component_id, run_key, definition_digest,
		snapshot_digest, change_digest, image_digest, manifest_digest, cluster_id, namespace_uid, job_name, pod_template, delivery_profile)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`
	args := append(coordinates, postgresJobTestDigest("e"), fmt.Sprintf("sha256:%x", sha256.Sum256(template)), postgresJobTestDigest("f"),
		postgresJobTestDigest("e"), coverage.ClusterID, coverage.NamespaceUID, JobName(key), template, material)
	if _, err := admin.Exec(t.Context(), insert, args...); err != nil {
		t.Fatal(err)
	}
	return coverage, plan
}

func checkJobActivationWaitsPastExpiry(t *testing.T, admin *pgx.Conn, runtime *pgxpool.Pool,
	coverage kubeobserve.JobAdmissionActivation, plan JobActivationPlan,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('iori:job-activation:' || $1, 0))`, coverage.NamespaceUID); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		// Deliberately keep the caller alive across expiry to exercise the SQL deadline.
		_, err := writeJobPlanActivation(ctx, runtime, coverage, plan)
		result <- err
	}()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocking bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory'
			AND NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&blocking)
		if err != nil {
			t.Fatal(err)
		}
		if blocking {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("activation failed before reaching the namespace lock: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	timer := time.NewTimer(time.Until(plan.ExpiresAt.Add(20 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; jobActivationSQLState(err) != "23514" || !strings.Contains(err.Error(), "expired during activation") {
		t.Fatalf("activation waiting across expiry was not rolled back: %v", err)
	}
	var count int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM iori_job_ledger.pod_admission_activations WHERE namespace_uid = $1`,
		coverage.NamespaceUID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired transaction left a durable activation: count=%d err=%v", count, err)
	}
}

func jobActivationSQLState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}
