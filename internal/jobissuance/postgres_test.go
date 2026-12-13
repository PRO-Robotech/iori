// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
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
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestJobIssuancePostgres(t *testing.T) {
	admin, runtime := issuancePostgresFixture(t)
	wal := &issuanceFixtureWAL{}
	open := func(slot Slot) *Postgres {
		t.Helper()
		repo, err := OpenPostgres(t.Context(), runtime, wal, slot)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(repo.Close)
		return repo
	}
	approval := receiptApproval("account-a")
	binding := workloaddelivery.Binding{FileName: "local-db-file", Kind: "database", Key: "private-key",
		Reference: workloaddelivery.Reference{Path: "database/data/private-name", Version: "314"}}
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
	first, second := open(attempt.slot), open(attempt.slot)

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

	t.Run("mutated replay and cross-account replay expose no receipt", func(t *testing.T) {
		mutated := binding
		mutated.Key = "changed-key"
		other := build(attempt.attemptID, receiptApproval("account-b"), binding)
		anotherEnvironment := receiptApprovalInEnvironment(approval.Scope.AccountID, "ien-0123456789abcdefh")
		otherEnv := build(attempt.attemptID, anotherEnvironment, binding)
		otherRepo, otherEnvRepo := open(other.slot), open(otherEnv.slot)
		for _, c := range []struct {
			repository *Postgres
			attempt    Attempt
			err        error
		}{
			{first, build(attempt.attemptID, approval, mutated), ErrConflict},
			{first, other, ErrUnavailable},
			{otherRepo, other, ErrConflict},
			{otherEnvRepo, otherEnv, ErrConflict},
		} {
			if got, err := c.repository.Record(t.Context(), c.attempt); err != c.err || got != (Receipt{}) {
				t.Fatalf("changed receipt escaped the exact store scope: %+v, %v", got, err)
			}
		}
		got, err := first.Record(t.Context(), attempt)
		if err != nil || !got.Matches(attempt) {
			t.Fatalf("original receipt lost after conflict: %v", err)
		}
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

	t.Run("immutable relation and distinct runtime admission", func(t *testing.T) {
		code := func(err error) string {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) {
				return pgErr.Code
			}
			return ""
		}
		if _, err := first.pool.Exec(t.Context(), `DELETE FROM iori_job_issuance.receipts`); code(err) != "42501" {
			t.Fatalf("receipt writer can delete rows: %v", err)
		}
		if _, err := admin.Exec(t.Context(), `UPDATE iori_job_issuance.receipts SET metadata = metadata`); code(err) != "23514" {
			t.Fatalf("administrator data path can change the immutable receipt: %v", err)
		}
		if opened, err := OpenPostgres(t.Context(), admin.Config(), wal, attempt.slot); err != ErrUnavailable || opened != nil {
			if opened != nil {
				opened.Close()
			}
			t.Fatalf("an unrestricted role could start the receipt store: %v", err)
		}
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

func issuancePostgresFixture(t *testing.T) (*pgxpool.Pool, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const database = "iori_job_issuance_test"
	const admin = "iori_dl01_admin"
	const writer = "iori_job_issuance_test_login"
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
	exec(cluster, "CREATE ROLE "+writer+" LOGIN IN ROLE iori_job_issuance_runtime")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE " + writer, "DROP ROLE iori_job_issuance_runtime"} {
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
	return target, config(writer, database)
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
