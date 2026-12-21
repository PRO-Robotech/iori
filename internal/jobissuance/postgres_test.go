// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestJobIssuancePostgres(t *testing.T) {
	approval := receiptApproval("account-a")
	binding := workloaddelivery.Binding{FileName: "local-db-file", Kind: "database", Key: "private-key",
		Reference:             workloaddelivery.Reference{Path: "database/data/private-name", Version: "314"},
		DatabaseBindingDigest: "sha256:" + strings.Repeat("b", 64)}
	build := func(attemptID string, approval workloadgrant.Approval, bindings ...workloaddelivery.Binding) Attempt {
		t.Helper()
		if bindings == nil {
			bindings = []workloaddelivery.Binding{}
		}
		attempt, err := NewAttempt(attemptID, approval.Job.TargetID, approval, bindings)
		if err != nil {
			t.Fatal(err)
		}
		return attempt
	}
	attempt := build(issuanceUUID("7"), approval, binding)
	other := build(attempt.attemptID, receiptApproval("account-b"), binding)
	otherEnv := build(attempt.attemptID, receiptApprovalInEnvironment(approval.Scope.AccountID, "ien-0123456789abcdefh"), binding)
	admin, runtimes := issuancePostgresFixture(t, attempt.slot, other.slot, otherEnv.slot)
	runtime := runtimes[0]
	wal := &issuanceFixtureWAL{}
	open := func(t *testing.T, config *pgxpool.Config, slot Slot) *Postgres {
		t.Helper()
		repo, err := OpenPostgres(t.Context(), config, wal, slot)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(repo.Close)
		return repo
	}
	checkRuntime := testpostgres.TraceAdmission(t, runtime)
	first, second := open(t, runtime, attempt.slot), open(t, runtime, attempt.slot)
	checkRuntime()

	t.Run("concurrent replays recover exactly one redacted receipt", func(t *testing.T) {
		type result struct {
			receipt Receipt
			err     error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for _, repository := range []*Postgres{first, second} {
			go func() {
				<-start
				receipt, err := repository.Record(t.Context(), attempt)
				results <- result{receipt: receipt, err: err}
			}()
		}
		close(start)
		a, b := <-results, <-results
		if a.err != nil || b.err != nil || !a.receipt.Matches(attempt) || a.receipt != b.receipt || wal.confirms.Load() != 2 {
			t.Fatalf("concurrent receipt replay = %+v and %+v, WAL confirms = %d", a, b, wal.confirms.Load())
		}
		var data string
		var count int
		if err := admin.QueryRow(t.Context(), `SELECT count(*), min(convert_from(metadata, 'UTF8'))
			FROM iori_job_issuance.receipts`).Scan(&count, &data); err != nil || count != 1 || data != attempt.CanonicalMetadata() {
			t.Fatalf("expected the single exact record: count %d, error %v", count, err)
		}
		for _, private := range []string{binding.Path, binding.Key, approval.Scope.VaultNamespace} {
			if strings.Contains(data, private) {
				t.Fatal("the stored receipt contained a raw Vault locator")
			}
		}
	})

	t.Run("same-slot conflicts expose no receipt", func(t *testing.T) {
		mutated := binding
		mutated.Key = "changed-key"
		differentPod := approval
		differentPod.Query.PodUID = issuanceUUID("9")
		for _, retry := range []Attempt{
			build(attempt.attemptID, approval, mutated),
			build(attempt.attemptID, differentPod, binding),
		} {
			if got, err := first.Record(t.Context(), retry); err != ErrConflict || got != (Receipt{}) {
				t.Fatalf("changed data in the same attempt returned receipt or wrong error: %+v, %v", got, err)
			}
		}
		if got, err := first.Record(t.Context(), other); err != ErrUnavailable || got != (Receipt{}) {
			t.Fatalf("the original repository accepted a foreign slot: %+v, %v", got, err)
		}
		got, err := first.Record(t.Context(), attempt)
		if err != nil || !got.Matches(attempt) {
			t.Fatalf("original receipt lost after conflict: %v", err)
		}
	})

	t.Run("cross-slot attempt IDs are independent even in the same database", func(t *testing.T) {
		for i, foreign := range []Attempt{other, otherEnv} {
			repository := open(t, runtimes[i+1], foreign.slot)
			got, err := repository.Record(t.Context(), foreign)
			if err != nil || !got.Matches(foreign) || got.Digest == attempt.Digest() {
				t.Fatalf("attempt ID was not scoped to the exact slot: %+v, %v", got, err)
			}
		}
	})

	t.Run("direct SQL only sees its slot even after switching to the shared group", func(t *testing.T) {
		ctx := t.Context()
		tx, err := first.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		assertSlot := func() {
			t.Helper()
			const read = `SELECT count(*), min(receipt_digest) FROM iori_job_issuance.receipts
				WHERE attempt_id = $1::text::uuid`
			var count int
			var digest string
			if err := tx.QueryRow(ctx, read, attempt.attemptID).Scan(&count, &digest); err != nil ||
				count != 1 || digest != attempt.Digest() {
				t.Fatalf("login could not see exactly its own receipt: %d, %v", count, err)
			}
		}
		assertSlot()
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE iori_job_issuance_runtime"); err != nil {
			t.Fatal(err)
		}
		assertSlot()
		foreign := build(issuanceUUID("a"), receiptApproval("account-b"), binding)
		if err := insertIssuanceFixture(ctx, tx.Exec, foreign, []byte(foreign.CanonicalMetadata())); issuanceSQLState(err) != "42501" {
			t.Fatalf("shared runtime group could write a foreign slot: %v", err)
		}
		assertNoIssuance(t, admin, foreign.attemptID)
	})

	t.Run("a lost WAL confirmation fails closed and recovers the database timestamp", func(t *testing.T) {
		empty := build(issuanceUUID("8"), approval)
		wal.reject.Store(true)
		defer wal.reject.Store(false)
		if got, err := first.Record(t.Context(), empty); err != ErrUnavailable || got != (Receipt{}) {
			t.Fatalf("unconfirmed receipt exposed a result: %+v, %v", got, err)
		}
		var recordedAt time.Time
		if err := admin.QueryRow(t.Context(), `SELECT recorded_at FROM iori_job_issuance.receipts
			WHERE attempt_id = $1::text::uuid`, empty.attemptID).Scan(&recordedAt); err != nil {
			t.Fatal(err)
		}
		wal.reject.Store(false)
		if got, err := second.Record(t.Context(), empty); err != nil || !got.Matches(empty) || !got.RecordedAt.Equal(recordedAt) {
			t.Fatalf("exact retry after uncertain confirmation did not recover the durable receipt: %+v, %v", got, err)
		}
	})

	t.Run("runtime cannot persist overrides, extra fields or noncanonical bytes", func(t *testing.T) {
		valid := build(issuanceUUID("b"), approval, binding)
		for _, test := range []struct {
			name, object, key string
			value             any
			remove            bool
		}{
			{name: "unknown root field", key: "extra", value: "fixture-only"},
			{name: "unknown pod field", object: "pod", key: "extra", value: "fixture-only"},
			{name: "unknown job field", object: "job", key: "extra", value: "fixture-only"},
			{name: "unknown assignment field", object: "pair", key: "extra", value: "fixture-only"},
			{name: "unknown binding field", object: "bindings", key: "extra", value: "fixture-only"},
			{name: "missing digest", key: "acl_digest", remove: true},
			{name: "number in string revision", object: "pair", key: "revision", value: 1},
			{name: "invalid typed identifier", object: "pod", key: "audit_id", value: "not-an-id"},
			{name: "invalid binding digest", object: "bindings", key: "locator_digest", value: "not-a-digest"},
			{name: "crossed coordinate", object: "slot", key: "account_id", value: "account-b"},
		} {
			t.Run(test.name, func(t *testing.T) {
				var metadata map[string]any
				if err := json.Unmarshal([]byte(valid.CanonicalMetadata()), &metadata); err != nil {
					t.Fatal(err)
				}
				fields := metadata
				switch test.object {
				case "":
				case "bindings":
					fields = metadata[test.object].([]any)[0].(map[string]any)
				default:
					fields = metadata[test.object].(map[string]any)
				}
				if test.remove {
					delete(fields, test.key)
				} else {
					fields[test.key] = test.value
				}
				body, err := workloaddelivery.EncodePrepare(metadata)
				if err != nil {
					t.Fatal(err)
				}
				if err := insertIssuanceFixture(t.Context(), first.pool.Exec, valid, body); issuanceSQLState(err) != "23514" {
					t.Fatalf("malformed metadata reached storage: %v", err)
				}
			})
		}
		for _, body := range []string{
			" " + valid.CanonicalMetadata(),
			strings.Replace(valid.CanonicalMetadata(), `"version":1`, `"version":1.0`, 1),
			`{"version":1,` + valid.CanonicalMetadata()[1:],
		} {
			if err := insertIssuanceFixture(t.Context(), first.pool.Exec, valid, []byte(body)); issuanceSQLState(err) != "23514" {
				t.Fatalf("noncanonical metadata reached storage: %v", err)
			}
		}
		assertNoIssuance(t, admin, valid.attemptID)
	})

	assertRejected := func(t *testing.T, config *pgxpool.Config, slot Slot) {
		t.Helper()
		if opened, err := OpenPostgres(t.Context(), config, wal, slot); err != ErrUnavailable || opened != nil {
			if opened != nil {
				opened.Close()
			}
			t.Fatalf("invalid login, slot or policy started the receipt store: %v", err)
		}
	}

	t.Run("startup pins both SQL identities to the login", func(t *testing.T) {
		ctx := t.Context()
		login := runtime.ConnConfig.User
		adminConn, err := pgx.ConnectConfig(ctx, admin.Config().ConnConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer adminConn.Close(ctx)
		if _, err := adminConn.Exec(ctx, "SET SESSION AUTHORIZATION "+pgx.Identifier{login}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		var sessionUser, currentUser string
		if err := adminConn.QueryRow(ctx, "SELECT session_user, current_user").Scan(&sessionUser, &currentUser); err != nil ||
			sessionUser != login || currentUser != login {
			t.Fatalf("fixture did not switch both SQL identities: %v", err)
		}
		if err := admitPostgres(ctx, adminConn, attempt.slot); err != ErrUnavailable {
			t.Fatalf("the original privileged login was admitted after both SQL identities changed: %v", err)
		}

		options := runtime.Copy()
		options.ConnConfig.RuntimeParams["options"] = "-c role=iori_job_issuance_runtime"
		conn, err := pgx.ConnectConfig(ctx, options.ConnConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		if err := conn.QueryRow(ctx, "SELECT session_user, current_user").Scan(&sessionUser, &currentUser); err != nil ||
			sessionUser != login || currentUser != "iori_job_issuance_runtime" {
			t.Fatalf("fixture startup options did not change the current role: %v", err)
		}
		assertRejected(t, options, attempt.slot)

		primary := runtime.Copy()
		primary.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
		primary.ConnConfig.RuntimeParams["options"] = "-c search_path=public"
		repository := open(t, primary, attempt.slot)
		var searchPath string
		if err := repository.pool.QueryRow(ctx, "SHOW search_path").Scan(&searchPath); err != nil || searchPath != receiptSearchPath {
			t.Fatalf("startup options changed the admitted search path: %v", err)
		}
	})

	t.Run("startup rejects caller-supplied session hooks", func(t *testing.T) {
		var called atomic.Bool
		poolHook := admin.Config()
		poolHook.AfterConnect = func(context.Context, *pgx.Conn) error {
			called.Store(true)
			return nil
		}
		rawHook := admin.Config()
		rawHook.ConnConfig.AfterConnect = func(context.Context, *pgconn.PgConn) error {
			called.Store(true)
			return nil
		}
		customValidator := runtime.Copy()
		customValidator.ConnConfig.ValidateConnect = func(context.Context, *pgconn.PgConn) error {
			called.Store(true)
			return nil
		}
		for _, config := range []*pgxpool.Config{poolHook, rawHook, customValidator} {
			assertRejected(t, config, attempt.slot)
		}
		if called.Load() {
			t.Fatal("an unapproved startup callback received a live database connection")
		}
	})

	t.Run("startup admits only the dedicated role closure", func(t *testing.T) {
		ctx := t.Context()
		writer := pgx.Identifier{runtime.ConnConfig.User}.Sanitize()
		const extra = "iori_job_issuance_fixture_unrelated"
		exec := func(sql string) {
			t.Helper()
			if _, err := admin.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		exec("CREATE ROLE " + extra + " NOLOGIN")
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.Exec(cleanup, "DROP ROLE "+extra); err != nil {
				t.Error(err)
			}
		})

		exec("GRANT " + extra + " TO " + writer + " WITH INHERIT FALSE")
		assertRejected(t, runtime, attempt.slot)
		exec("REVOKE " + extra + " FROM " + writer)

		exec("GRANT " + extra + " TO iori_job_issuance_runtime WITH INHERIT FALSE")
		exec("GRANT " + extra + " TO iori_job_issuance_runtime WITH SET FALSE")
		assertRejected(t, runtime, attempt.slot)
		exec("REVOKE " + extra + " FROM iori_job_issuance_runtime")

		exec("GRANT iori_job_issuance_runtime TO " + writer + " WITH ADMIN OPTION")
		assertRejected(t, runtime, attempt.slot)
		exec("REVOKE ADMIN OPTION FOR iori_job_issuance_runtime FROM " + writer)
		open(t, runtime, attempt.slot)
	})

	t.Run("immutable relation and distinct slot login admission", func(t *testing.T) {
		ctx := t.Context()
		if _, err := first.pool.Exec(ctx, "DELETE FROM iori_job_issuance.receipts"); issuanceSQLState(err) != "42501" {
			t.Fatalf("receipt writer can delete rows: %v", err)
		}
		if _, err := first.pool.Exec(ctx, "SELECT * FROM iori_job_issuance.writer_slots"); issuanceSQLState(err) != "42501" {
			t.Fatalf("receipt writer can read login enrollment: %v", err)
		}
		if _, err := first.pool.Exec(ctx, "UPDATE iori_job_issuance.writer_slots SET account_id = account_id"); issuanceSQLState(err) != "42501" {
			t.Fatalf("receipt writer can modify login enrollment: %v", err)
		}
		if _, err := admin.Exec(ctx, "UPDATE iori_job_issuance.receipts SET metadata = metadata"); issuanceSQLState(err) != "23514" {
			t.Fatalf("administrator data path can change the immutable receipt: %v", err)
		}
		assertRejected(t, admin.Config(), attempt.slot)
		for _, slot := range []Slot{other.slot, otherEnv.slot,
			{InstallationID: "another-install", AccountID: "account-a", ProjectID: "project-a",
				ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", ComponentID: "app"},
			{InstallationID: "install-a", AccountID: "account-a", ProjectID: "another-project",
				ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", ComponentID: "app"},
			{InstallationID: "install-a", AccountID: "account-a", ProjectID: "project-a",
				ApplicationID: "iap-0123456789abcdefh", EnvironmentID: "ien-0123456789abcdefg", ComponentID: "app"},
			{InstallationID: "install-a", AccountID: "account-a", ProjectID: "project-a",
				ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", ComponentID: "other-component"},
		} {
			assertRejected(t, runtime, slot)
		}

		if _, err := admin.Exec(ctx, "UPDATE iori_job_issuance.writer_slots SET writer_name = 'other-login' WHERE writer_name = $1",
			runtime.ConnConfig.User); err != nil {
			t.Fatal(err)
		}
		assertRejected(t, runtime, attempt.slot)
		if _, err := admin.Exec(ctx, "UPDATE iori_job_issuance.writer_slots SET writer_name = $1 WHERE writer_name = 'other-login'",
			runtime.ConnConfig.User); err != nil {
			t.Fatal(err)
		}

		if _, err := admin.Exec(ctx, "ALTER POLICY writer_slot ON iori_job_issuance.receipts USING (true)"); err != nil {
			t.Fatal(err)
		}
		assertRejected(t, runtime, attempt.slot)
	})
}

type issuanceFixtureWAL struct {
	confirms atomic.Uint64
	reject   atomic.Bool
}

func (*issuanceFixtureWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("expected isolated issuance fixture PostgreSQL primary")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "issuance-fixture-standby"}, nil
}

func (a *issuanceFixtureWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	a.confirms.Add(1)
	if a.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("fixture WAL confirmation unavailable")
	}
	return nil
}

func insertIssuanceFixture(ctx context.Context,
	exec func(context.Context, string, ...any) (pgconn.CommandTag, error), attempt Attempt, body []byte,
) error {
	const insert = `INSERT INTO iori_job_issuance.receipts (` + receiptColumns + `)
		VALUES ($1, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9::text::uuid, $10::text::uuid, $11)`
	slot := attempt.slot
	_, err := exec(ctx, insert, slot.InstallationID, attempt.attemptID, slot.AccountID, slot.ProjectID,
		slot.ApplicationID, slot.EnvironmentID, slot.ComponentID, attempt.runKey, attempt.jobUID, attempt.podUID, body)
	return err
}

func issuanceSQLState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func assertNoIssuance(t *testing.T, admin *pgxpool.Pool, attemptID string) {
	t.Helper()
	const exists = `SELECT EXISTS (SELECT FROM iori_job_issuance.receipts WHERE attempt_id = $1::text::uuid)`
	var persisted bool
	if err := admin.QueryRow(t.Context(), exists, attemptID).Scan(&persisted); err != nil || persisted {
		t.Fatalf("rejected attempt left a receipt: %v, %v", persisted, err)
	}
}

func issuancePostgresFixture(t *testing.T, slots ...Slot) (*pgxpool.Pool, []*pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const database = "iori_job_issuance_test"
	const admin = "iori_dl01_admin"
	config := func(user, db string) *pgxpool.Config {
		t.Helper()
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, user, db))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	connect := func(cfg *pgxpool.Config) *pgxpool.Pool {
		t.Helper()
		pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	exec := func(pool *pgxpool.Pool, query string) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), query, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	cluster := connect(config(admin, "postgres"))
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	exec(cluster, "CREATE DATABASE "+database)
	exec(cluster, "CREATE ROLE iori_job_issuance_runtime NOLOGIN")
	var logins []*pgxpool.Config
	drop := []string{"DROP DATABASE " + database}
	for i := range slots {
		writer := fmt.Sprintf("iori_job_issuance_test_login_%d", i)
		exec(cluster, "CREATE ROLE "+writer+" LOGIN IN ROLE iori_job_issuance_runtime")
		logins = append(logins, config(writer, database))
		drop = append(drop, "DROP ROLE "+writer)
	}
	drop = append(drop, "DROP ROLE iori_job_issuance_runtime")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range drop {
			if _, err := cluster.Exec(ctx, query); err != nil {
				t.Error(err)
			}
		}
	})
	target := connect(config(admin, database))
	contract, err := os.ReadFile("../../deploy/postgresql/20261213010000_job_issuance.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		exec(target, string(contract))
	}
	exec(target, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_issuance_runtime")
	const enroll = `INSERT INTO iori_job_issuance.writer_slots (writer_role, writer_name,
		installation_id, account_id, project_id, application_id, environment_id, component_id)
		SELECT oid, rolname, $2, $3, $4, $5, $6, $7 FROM pg_catalog.pg_roles WHERE rolname = $1 AND rolcanlogin`
	for i, slot := range slots {
		tag, err := target.Exec(t.Context(), enroll, logins[i].ConnConfig.User, slot.InstallationID,
			slot.AccountID, slot.ProjectID, slot.ApplicationID, slot.EnvironmentID, slot.ComponentID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("could not enroll the fixture writer: %v", err)
		}
	}
	return target, logins
}

func issuanceUUID(last string) string { return "00000000-0000-4000-8000-00000000000" + last }

func receiptApproval(account string) workloadgrant.Approval {
	return receiptApprovalInEnvironment(account, "ien-0123456789abcdefg")
}

func receiptApprovalInEnvironment(account, environment string) workloadgrant.Approval {
	digest := "sha256:" + strings.Repeat("a", 64)
	scope := workloaddelivery.Scope{InstallationID: "install-a", ClusterID: "cluster-a", AccountID: account, ProjectID: "project-a",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: environment, ComponentID: "app",
		NamespaceUID: issuanceUUID("2"), ServiceAccountUID: issuanceUUID("3"), ProfileID: "profile-a", ProfileDigest: digest,
		LaunchPlanDigest: digest, VaultNamespace: "private/vault/namespace", AssignmentGeneration: "7", Revision: "12"}
	key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: "run-a",
		Address: store.Address{AccountID: account, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
	return workloadgrant.Approval{
		Query: workloaddelivery.PrepareQuery{PodName: "native-pod", PodUID: issuanceUUID("1"), ProfileID: scope.ProfileID,
			LaunchPlanDigest: digest, MaterialDigest: digest},
		Scope: scope, AuditID: issuanceUUID("4"), PodOwnerUID: issuanceUUID("5"), RootControllerUID: issuanceUUID("5"), FenceTargetID: "target-a",
		ProtectedTargetsDigest: digest, FenceInventoryDigest: digest, ACLDigest: digest,
		Projection: vaultgrant.AppliedProjection{Revision: "1", Digest: digest},
		Job: workloadgrant.JobProvenance{OwnerID: "owner-a", TargetID: "target-a", ControllerID: "controller-a", RunKey: key.RunKey,
			DefinitionDigest: digest, ChangeDigest: digest, Name: jobledger.JobName(key), UID: issuanceUUID("5")},
	}
}
