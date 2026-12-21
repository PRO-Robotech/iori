// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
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
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

func TestApprovedWorkloadPlanPostgres(t *testing.T) {
	admin, config := planStoreFixture(t)
	authority := &planFixtureAuthority{}
	publication := publishedPlanFixture(t, admin, authority)
	open := func() *PostgresStore {
		t.Helper()
		repo, err := OpenPostgresStore(t.Context(), config, publication)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(repo.Close)
		return repo
	}
	writer, reader := open(), open()
	record := planFixture("frontend", "original")
	var original effectreadback.ApprovedWorkloadPlan
	find := func(t *testing.T, query effectreadback.WorkloadProfileQuery) *effectreadback.ApprovedWorkloadPlan {
		t.Helper()
		found, err := reader.FindApprovedWorkloadPlan(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}

	t.Run("approval_and_exact_replay", func(t *testing.T) {
		if got := find(t, record.Selection); got != nil || authority.confirms.Load() != 1 {
			t.Fatal("empty store requires WAL confirmation")
		}
		expected, err := effectreadback.CanonicalApprovedWorkloadPlan(record)
		if err != nil {
			t.Fatal(err)
		}
		var before time.Time
		if err := admin.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		record.ApprovedAt = time.Unix(0, 0)
		original, err = writer.PutApprovedWorkloadPlan(t.Context(), record)
		if err != nil || original.Selection != record.Selection ||
			!bytes.Equal(original.Data, expected) || original.ApprovedAt.Before(before) || original.ApprovedAt.Location() != time.UTC {
			t.Fatalf("initial approval: %+v, %v", original, err)
		}
		record.Data = append(json.RawMessage("\n "), expected...)
		record.ApprovedAt = time.Unix(42, 0)
		replayed, err := reader.PutApprovedWorkloadPlan(t.Context(), record)
		if err != nil {
			t.Fatal(err)
		}
		assertPlan(t, &replayed, original)
		assertPlan(t, find(t, record.Selection), original)
		wildcard := record.Selection
		wildcard.ProfileID = ""
		assertPlan(t, find(t, wildcard), original)
		if _, err := writer.PutApprovedWorkloadPlan(t.Context(), effectreadback.ApprovedWorkloadPlan{
			Selection: wildcard, Data: original.Data,
		}); err == nil {
			t.Fatal("publication accepted an omitted profile ID")
		}
	})

	t.Run("scope_and_immutability", func(t *testing.T) {
		mismatches := map[string]func(*effectreadback.WorkloadProfileQuery){
			"installation": func(q *effectreadback.WorkloadProfileQuery) { q.InstallationID = "elsewhere" },
			"account":      func(q *effectreadback.WorkloadProfileQuery) { q.Scope.Address.AccountID = "other" },
			"project":      func(q *effectreadback.WorkloadProfileQuery) { q.Scope.Address.ProjectID = "other" },
			"application":  func(q *effectreadback.WorkloadProfileQuery) { q.Scope.Address.ApplicationID = "iap-00000000000000012" },
			"environment":  func(q *effectreadback.WorkloadProfileQuery) { q.Scope.Address.EnvironmentID = "ien-00000000000000022" },
			"generation":   func(q *effectreadback.WorkloadProfileQuery) { q.Scope.AssignmentGeneration++ },
			"revision":     func(q *effectreadback.WorkloadProfileQuery) { q.Scope.SpecRevision++ },
			"targets":      func(q *effectreadback.WorkloadProfileQuery) { q.Scope.ProtectedTargetsDigest = planDigest("b") },
			"target":       func(q *effectreadback.WorkloadProfileQuery) { q.Target.TargetID = "workloads-beta" },
			"component":    func(q *effectreadback.WorkloadProfileQuery) { q.ComponentID = "backend" },
			"profile":      func(q *effectreadback.WorkloadProfileQuery) { q.ProfileID = "other" },
		}
		for name, change := range mismatches {
			query := record.Selection
			change(&query)
			if got := find(t, query); got != nil {
				t.Errorf("different %s matched the approved plan", name)
			}
		}
		for _, candidate := range []effectreadback.ApprovedWorkloadPlan{
			planFixture("frontend", "changed-id"),
			{Selection: original.Selection,
				Data: bytes.Replace(original.Data, []byte("cluster-a"), []byte("cluster-b"), 1)},
		} {
			before := authority.confirms.Load()
			got, err := writer.PutApprovedWorkloadPlan(t.Context(), candidate)
			if !errors.Is(err, effectreadback.ErrWorkloadPlanConflict) || authority.confirms.Load() != before+1 || got.Data != nil {
				t.Fatalf("conflict must be WAL confirmed: %v", err)
			}
		}
		assertPlan(t, find(t, record.Selection), original)
	})

	t.Run("durable_recovery", func(t *testing.T) {
		candidate := planFixture("uncertain-write", "approval")
		missing := planFixture("absent", "approval").Selection
		authority.rejectConfirmation.Store(true)
		t.Cleanup(func() { authority.rejectConfirmation.Store(false) })
		if got, err := writer.PutApprovedWorkloadPlan(t.Context(), candidate); !errors.Is(err, errPlanStore) || got.Data != nil {
			t.Fatalf("uncertain local commit: %v", err)
		}
		if got, err := writer.PutApprovedWorkloadPlan(t.Context(), planFixture("frontend", "conflict")); !errors.Is(err, errPlanStore) || got.Data != nil {
			t.Fatalf("uncertain conflict: %v", err)
		}
		for _, query := range []effectreadback.WorkloadProfileQuery{record.Selection, missing, candidate.Selection} {
			got, err := reader.FindApprovedWorkloadPlan(t.Context(), query)
			if !errors.Is(err, errPlanStore) || got != nil {
				t.Fatalf("uncertain read: %v", err)
			}
		}
		authority.rejectConfirmation.Store(false)
		saved := find(t, candidate.Selection)
		if saved == nil || saved.ApprovedAt.IsZero() {
			t.Fatal("local commit should be recoverable after WAL confirmation returns")
		}
		retry, err := writer.PutApprovedWorkloadPlan(t.Context(), candidate)
		if err != nil {
			t.Fatal(err)
		}
		assertPlan(t, &retry, *saved)
		if got := find(t, missing); got != nil {
			t.Fatal("missing component appeared after recovery")
		}
	})

	t.Run("concurrent_approval", func(t *testing.T) {
		type result struct {
			plan effectreadback.ApprovedWorkloadPlan
			err  error
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for id, repo := range map[string]*PostgresStore{"first": writer, "second": reader} {
			go func() {
				<-start
				plan, err := repo.PutApprovedWorkloadPlan(t.Context(), planFixture("contested", id))
				results <- result{plan: plan, err: err}
			}()
		}
		close(start)
		accepted, rejected := <-results, <-results
		if accepted.err != nil {
			accepted, rejected = rejected, accepted
		}
		if accepted.err != nil || !errors.Is(rejected.err, effectreadback.ErrWorkloadPlanConflict) {
			t.Fatalf("one approval required: %v, %v", accepted.err, rejected.err)
		}
		assertPlan(t, find(t, accepted.plan.Selection), accepted.plan)
	})

	t.Run("restricted_sql_login", func(t *testing.T) {
		const table = "iori_workload_plan.approved_plans"
		for _, statement := range []string{
			"UPDATE " + table + " SET profile_id = 'mutated'",
			"DELETE FROM " + table,
			"TRUNCATE " + table,
			"ALTER TABLE " + table + " DROP COLUMN data",
			"CREATE TABLE iori_workload_plan.unauthorized (id integer)",
			"INSERT INTO " + table + " (approved_at) VALUES (clock_timestamp())",
		} {
			if _, err := writer.pool.Exec(t.Context(), statement); err == nil {
				t.Errorf("unsafe SQL succeeded: %s", statement)
			} else {
				var sqlError interface{ SQLState() string }
				if !errors.As(err, &sqlError) || sqlError.SQLState() != "42501" {
					t.Errorf("expected permission denied on %s: %v", statement, err)
				}
			}
		}
		for _, privilege := range []string{"UPDATE (data)", "INSERT (approved_at)"} {
			execFixtureSQL(t, admin, "GRANT "+privilege+" ON "+table+" TO "+config.ConnConfig.User)
			if err := publication.Refresh(t.Context(), admin); err == nil {
				t.Fatalf("controller published a contract with %s", privilege)
			}
			if got, err := reader.FindApprovedWorkloadPlan(t.Context(), record.Selection); got != nil || !errors.Is(err, errPlanStore) {
				t.Fatalf("pooled reader exposed a plan with %s: %v", privilege, err)
			}
			execFixtureSQL(t, admin, "REVOKE "+privilege+" ON "+table+" FROM "+config.ConnConfig.User)
			if err := publication.Refresh(t.Context(), admin); err != nil {
				t.Fatal(err)
			}
			assertPlan(t, find(t, record.Selection), original)
		}
		const insert = `INSERT INTO ` + table + ` (` + planKey + `, profile_id, data)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
		candidate := planFixture("unsafe-sql", "approval")
		args := append(selectionArgs(candidate.Selection), candidate.Selection.ProfileID)
		for _, malformed := range [][]byte{
			[]byte(`{"profileId":"other"}`),
			[]byte(`{"profileId":"approval","profileId":"approval"}`),
			make([]byte, (4<<20)+1),
		} {
			_, err := writer.pool.Exec(t.Context(), insert, append(args, malformed)...)
			var sqlError interface{ SQLState() string }
			if !errors.As(err, &sqlError) || sqlError.SQLState() != "23514" {
				t.Fatalf("expected SQL data constraint: %v", err)
			}
		}
		tx, err := writer.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		if _, err := tx.Exec(t.Context(), `SET LOCAL synchronous_commit = 'off'`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), insert, append(args, []byte(candidate.Data))...); err == nil {
			t.Fatal("SQL insert on an undurable session succeeded")
		}
	})
}

func assertPlan(t *testing.T, got *effectreadback.ApprovedWorkloadPlan, want effectreadback.ApprovedWorkloadPlan) {
	t.Helper()
	if got == nil || got.Selection != want.Selection ||
		!bytes.Equal(got.Data, want.Data) || got.ApprovedAt != want.ApprovedAt {
		t.Fatalf("approved record changed: got %+v, want %+v", got, want)
	}
}

func planDigest(hex string) string { return "sha256:" + strings.Repeat(hex, 64) }

func planFixture(component, profile string) effectreadback.ApprovedWorkloadPlan {
	digest := planDigest("a")
	data := fmt.Sprintf(`{"profileId":%q,"clusterId":"cluster-a","namespaceUid":"namespace-uid","serviceAccountUid":"service-account-uid",
		"vaultAuthMount":"kubernetes","vaultRole":"app-role","vaultAudience":"vault","aclDigest":%q,
		"launchPlanDigest":%q,"profileDigest":%q,"bindings":[],"render":[]}`, profile, digest, digest, digest)
	return effectreadback.ApprovedWorkloadPlan{
		Selection: effectreadback.WorkloadProfileQuery{
			InstallationID: "install",
			Scope: statusevidence.Scope{
				Address: store.Address{AccountID: "account", ProjectID: "project",
					ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"},
				AssignmentGeneration: 5, SpecRevision: 9, ProtectedTargetsDigest: digest,
			},
			Target: store.FenceTarget{Kind: "workloads", TargetID: "workloads-alpha"}, ComponentID: component, ProfileID: profile,
		},
		Data: json.RawMessage(data),
	}
}

type planFixtureAuthority struct {
	confirms           atomic.Uint64
	rejectConfirmation atomic.Bool
}

func (a *planFixtureAuthority) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected PostgreSQL fixture")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "workload-plan-test-standby"}, nil
}

func (a *planFixtureAuthority) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	a.confirms.Add(1)
	if a.rejectConfirmation.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("fixture WAL confirmation unavailable")
	}
	return nil
}

func publishedPlanFixture(t *testing.T, admin store.QueryRower, authority *planFixtureAuthority) *testpostgres.WorkloadPlanPublication {
	t.Helper()
	publication := &testpostgres.WorkloadPlanPublication{WAL: authority}
	if err := publication.Refresh(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	return publication
}

func planStoreFixture(t *testing.T) (*pgxpool.Pool, *pgxpool.Config) {
	t.Helper()
	return openPlanStoreFixture(t, false)
}

func openPlanStoreFixture(t *testing.T, jobPlans bool) (*pgxpool.Pool, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const database = "iori_approved_workload_plans_test"
	const admin = "iori_dl01_admin"
	parse := func(role, db string) *pgxpool.Config {
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, role, db))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	connect := func(role, db string) *pgxpool.Pool {
		pool, err := pgxpool.NewWithConfig(t.Context(), parse(role, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := connect(admin, "postgres")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	runtime := testpostgres.ProvisionWorkloadPlanLogin(t, cluster)
	// The DL01 PostgreSQL server is also used by the ledger and issuance
	// packages. Release the Job-specific group after dropping this database,
	// including when fixture setup fails before a test starts.
	if jobPlans {
		execFixtureSQL(t, cluster, "CREATE ROLE iori_job_plan_runtime NOLOGIN")
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cluster.Exec(ctx, "DROP ROLE iori_job_plan_runtime"); err != nil {
				t.Error(err)
			}
		})
	}
	execFixtureSQL(t, cluster, "CREATE DATABASE "+database)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(ctx, "DROP DATABASE "+database); err != nil {
			t.Error(err)
		}
	})
	owner := connect(admin, database)
	migration, err := os.ReadFile("../../deploy/postgresql/20261205075400_workload_plans.sql")
	if err != nil {
		t.Fatal(err)
	}
	execFixtureSQL(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	execFixtureSQL(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	execFixtureSQL(t, owner, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_plan_runtime")
	return owner, parse(runtime, database)
}

func execFixtureSQL(t *testing.T, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}
