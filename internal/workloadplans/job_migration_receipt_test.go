// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestApprovedJobMigrationReceiptPostgres(t *testing.T) {
	admin, cfg, workloadConfig := jobPlanStoreFixture(t)
	wal := &planFixtureAuthority{}
	writer := openJobMigrationTestStore(t, cfg, wal)

	entry := jobPlanFixtureAt(t, "migration-run", 1<<53+1, 1<<53+3)
	target := JobMigrationApprovalTarget{Selection: entry.Selection, DefinitionDigest: entry.DefinitionDigest}
	approval := jobMigrationApprovalFixture(entry, time.Now().UTC().Truncate(time.Second).Add(time.Minute))
	permit := signJobMigrationTestApproval(t, approval)
	migrationPlan := attachJobMigrationTestApproval(t, entry, permit)

	expectReadError := func(target JobMigrationApprovalTarget, want error) {
		t.Helper()
		if got, err := writer.ReadJobMigrationApproval(t.Context(), target); !errors.Is(err, want) || len(got.Receipt) != 0 {
			t.Fatalf("read returned a receipt or wrong error: %v, want %v", err, want)
		}
	}
	expectPutError := func(target JobMigrationApprovalTarget, evidence JobMigrationApprovalEvidence, want error) {
		t.Helper()
		if err := writer.PutJobMigrationApproval(t.Context(), target, evidence); !errors.Is(err, want) {
			t.Fatalf("put returned %v, want %v", err, want)
		}
	}

	expectReadError(target, ErrJobMigrationApprovalNotFound)
	if wal.confirms.Load() != 1 {
		t.Fatal("absence did not require WAL confirmation")
	}
	if _, err := writer.PutApprovedJobPlan(t.Context(), migrationPlan); !errors.Is(err, ErrJobMigrationApprovalConflict) {
		t.Fatalf("plan froze without a stored permit: %v", err)
	}

	wrongDigest := target
	wrongDigest.DefinitionDigest = planDigest("f")
	expectPutError(wrongDigest, permit, jobledger.ErrDenied)
	foreign := target
	foreign.Selection.Key.Address.EnvironmentID = "ien-00000000000000032"
	foreign.Selection.Gate.Scope.Address = foreign.Selection.Key.Address
	expectPutError(foreign, permit, jobledger.ErrDenied)
	invalid := target
	invalid.Selection.Gate.Open = false
	expectPutError(invalid, permit, jobledger.ErrInvalid)

	wal.rejectConfirmation.Store(true)
	expectReadError(target, jobledger.ErrUnavailable)
	expectPutError(target, permit, jobledger.ErrUnavailable)
	expectReadError(target, jobledger.ErrUnavailable)
	wal.rejectConfirmation.Store(false)
	writer.Close()
	expectReadError(target, jobledger.ErrUnavailable)
	expectPutError(target, permit, jobledger.ErrUnavailable)

	writer = openJobMigrationTestStore(t, cfg, wal)
	reader := openJobMigrationTestStore(t, cfg, wal)
	if err := reader.PutJobMigrationApproval(t.Context(), target, permit); err != nil {
		t.Fatalf("exact retry after the lost WAL confirmation failed: %v", err)
	}
	got, err := reader.ReadJobMigrationApproval(t.Context(), target)
	if err != nil || got.Selection != permit.Selection || !bytes.Equal(got.Receipt, permit.Receipt) {
		t.Fatalf("reopened store lost the exact permit: %v", err)
	}
	decoded, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(got.Selection, got.Receipt)
	if err != nil || decoded.Approval != approval {
		t.Fatalf("round trip changed the signed permit or its 64-bit coordinates: %v", err)
	}

	expectReadError(wrongDigest, jobledger.ErrDenied)
	expectReadError(foreign, ErrJobMigrationApprovalNotFound)
	conflicting := approval
	conflicting.Target.Job.DefinitionDigest = wrongDigest.DefinitionDigest
	expectPutError(wrongDigest, signJobMigrationTestApproval(t, conflicting), ErrJobMigrationApprovalConflict)
	expectPutError(target, signJobMigrationTestApproval(t, approval), ErrJobMigrationApprovalConflict)
	conflicting = approval
	conflicting.Target.Job.Key.Address = foreign.Selection.Key.Address
	conflicting.Target.Job.Gate.Scope.Address = foreign.Selection.Key.Address
	expectPutError(foreign, signJobMigrationTestApproval(t, conflicting), ErrJobMigrationApprovalConflict)
	expectReadError(foreign, ErrJobMigrationApprovalNotFound)
	if _, err := writer.PutApprovedJobPlan(t.Context(), entry); !errors.Is(err, ErrJobMigrationApprovalConflict) {
		t.Fatalf("ordinary plan ignored the migration approval: %v", err)
	}

	initial, err := writer.PutApprovedJobPlan(t.Context(), migrationPlan)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := reader.FindApprovedJobPlan(t.Context(), entry.Selection)
	assertJobPlan(t, persisted, err, initial)
	delivery, _, err := persisted.DecodeDeliveryProfile()
	if err != nil || delivery.DirectDelivery.JobMigration != permit.Selection || !bytes.Equal(delivery.JobMigrationApproval, permit.Receipt) {
		t.Fatalf("frozen profile lost the exact permit: %v", err)
	}
	retry, err := effectreadback.SetProtectedJobMigrationApproval(migrationPlan.DeliveryProfile, permit.Selection, permit.Receipt,
		planDigest("5"), planDigest("4"))
	if err != nil || !bytes.Equal(retry, migrationPlan.DeliveryProfile) {
		t.Fatalf("exact permit attachment is not idempotent: %v", err)
	}
	altered := signJobMigrationTestApproval(t, approval)
	if _, err := effectreadback.SetProtectedJobMigrationApproval(migrationPlan.DeliveryProfile, altered.Selection, altered.Receipt,
		planDigest("5"), planDigest("4")); !errors.Is(err, effectreadback.ErrWorkloadPlanConflict) {
		t.Fatalf("frozen permit replacement was accepted: %v", err)
	}
	if err := writer.PutJobMigrationApproval(t.Context(), target, permit); err != nil {
		t.Fatalf("exact permit retry after Job freeze failed: %v", err)
	}
	expectPutError(target, altered, ErrJobMigrationApprovalConflict)

	for _, statement := range []string{
		"UPDATE iori_job_plan.migration_approvals SET expires_at = expires_at",
		"DELETE FROM iori_job_plan.migration_approvals",
		"TRUNCATE iori_job_plan.migration_approvals",
	} {
		if _, err := writer.pool.Exec(t.Context(), statement); postgresCode(err) != "42501" {
			t.Fatalf("Job plan login could mutate approvals: %v", err)
		}
	}
	if _, err := admin.Exec(t.Context(), "UPDATE iori_job_plan.migration_approvals SET expires_at = expires_at"); postgresCode(err) != "23514" {
		t.Fatalf("approval trigger did not enforce immutability: %v", err)
	}
	foreignPool, err := pgxpool.NewWithConfig(t.Context(), workloadConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer foreignPool.Close()
	if _, err := foreignPool.Exec(t.Context(), "SELECT receipt FROM iori_job_plan.migration_approvals"); postgresCode(err) != "42501" {
		t.Fatalf("workload plan role could read Job migration approvals: %v", err)
	}
	tx, err := writer.pool.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	const columns = jobPlanKey + ", " + jobPlanValues
	if _, err := tx.Exec(t.Context(), `INSERT INTO iori_job_plan.approved_plans (`+columns+`)
		SELECT `+columns+` FROM ONLY iori_job_plan.approved_plans WHERE run_key = $1 ON CONFLICT DO NOTHING`,
		entry.Selection.Key.RunKey); postgresCode(err) != "23514" {
		t.Fatalf("a plan write with a stale transaction snapshot was admitted: %v", err)
	}
}

func TestJobMigrationApprovalExpiresDuringWALConfirmation(t *testing.T) {
	_, cfg, _ := jobPlanStoreFixture(t)
	writer := openJobMigrationTestStore(t, cfg, &planFixtureAuthority{})
	entry := jobPlanFixture(t, "migration-expiry")
	target := JobMigrationApprovalTarget{Selection: entry.Selection, DefinitionDigest: entry.DefinitionDigest}
	expires := time.Now().UTC().Truncate(time.Second).Add(4 * time.Second)
	permit := signJobMigrationTestApproval(t, jobMigrationApprovalFixture(entry, expires))
	if err := writer.PutJobMigrationApproval(t.Context(), target, permit); err != nil {
		t.Fatal(err)
	}
	delay := &jobMigrationExpiryWAL{expires: expires}
	reader := openJobMigrationTestStore(t, cfg, delay)
	if got, err := reader.ReadJobMigrationApproval(t.Context(), target); !errors.Is(err, ErrJobMigrationApprovalExpired) ||
		len(got.Receipt) != 0 || delay.confirms.Load() != 1 {
		t.Fatalf("read released an expired approval or conflated it with absence: %v", err)
	}
	if err := writer.PutJobMigrationApproval(t.Context(), target, permit); !errors.Is(err, ErrJobMigrationApprovalExpired) {
		t.Fatalf("expired permit was usable on retry: %v", err)
	}
	if _, err := writer.PutApprovedJobPlan(t.Context(), attachJobMigrationTestApproval(t, entry, permit)); !errors.Is(err, ErrJobMigrationApprovalExpired) {
		t.Fatalf("expired permit authorized a fresh Job plan: %v", err)
	}
}

type jobMigrationExpiryWAL struct {
	planFixtureAuthority
	expires time.Time
}

func (w *jobMigrationExpiryWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	timer := time.NewTimer(time.Until(w.expires))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return w.planFixtureAuthority.Confirm(ctx, approval, boundary)
	}
}

func TestJobMigrationApprovalSerializesWithOrdinaryFreeze(t *testing.T) {
	admin, cfg, _ := jobPlanStoreFixture(t)
	wal := &planFixtureAuthority{}
	second := openJobMigrationTestStore(t, cfg, wal)

	for _, name := range []string{"approval first", "ordinary plan first"} {
		t.Run(name, func(t *testing.T) {
			approvalFirst := name == "approval first"
			run := "freeze-first"
			if approvalFirst {
				run = "approval-first"
			}
			entry := jobPlanFixture(t, run)
			target := JobMigrationApprovalTarget{Selection: entry.Selection, DefinitionDigest: entry.DefinitionDigest}
			permit := signJobMigrationTestApproval(t, jobMigrationApprovalFixture(entry, time.Now().UTC().Truncate(time.Second).Add(time.Minute)))

			trace := &jobMigrationInsertPause{inserted: make(chan uint32, 1), resume: make(chan struct{})}
			firstConfig := cfg.Copy()
			firstConfig.ConnConfig.Tracer = trace
			first := openJobMigrationTestStore(t, firstConfig, wal)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			write := func(s *JobPostgresStore, saveApproval bool) error {
				if saveApproval {
					return s.PutJobMigrationApproval(ctx, target, permit)
				}
				_, err := s.PutApprovedJobPlan(ctx, entry)
				return err
			}
			firstResult, secondResult := make(chan error, 1), make(chan error, 1)
			go func() { firstResult <- write(first, approvalFirst) }()
			var pid uint32
			select {
			case pid = <-trace.inserted:
			case err := <-firstResult:
				t.Fatalf("first write completed before the receipt/plan lock: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			go func() { secondResult <- write(second, !approvalFirst) }()
			awaitJobMigrationLock(t, ctx, admin, pid)
			close(trace.resume)
			if err := <-firstResult; err != nil {
				t.Fatalf("first insert failed: %v", err)
			}
			if err := <-secondResult; !errors.Is(err, ErrJobMigrationApprovalConflict) {
				t.Fatalf("waiting insert missed the competing commit: %v", err)
			}
			_, err := second.ReadJobMigrationApproval(t.Context(), target)
			if (approvalFirst && err != nil) || (!approvalFirst && !errors.Is(err, ErrJobMigrationApprovalNotFound)) {
				t.Fatalf("final approval presence disagrees with the winning transaction: %v", err)
			}
		})
	}
}

func awaitJobMigrationLock(t *testing.T, ctx context.Context, admin *pgxpool.Pool, firstPID uint32) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
			WHERE locktype = 'advisory' AND NOT granted AND $1 = ANY(pg_catalog.pg_blocking_pids(pid)))`,
			int32(firstPID)).Scan(&blocked); err != nil {
			t.Fatalf("could not observe the second write waiting for the Job selection lock: %v", err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

type jobMigrationInsertPause struct {
	inserted chan uint32
	resume   chan struct{}
}

func (p *jobMigrationInsertPause) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (p *jobMigrationInsertPause) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil || !data.CommandTag.Insert() {
		return
	}
	p.inserted <- conn.PgConn().PID()
	select {
	case <-p.resume:
	case <-ctx.Done():
	}
}

func openJobMigrationTestStore(t *testing.T, cfg *pgxpool.Config, wal store.WALAuthority) *JobPostgresStore {
	t.Helper()
	plans, err := openFixtureJobPostgresStore(t.Context(), cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plans.Close)
	return plans
}

func jobMigrationApprovalFixture(entry ApprovedJobPlan, expires time.Time) dbordereffect.CNPGMigrationApproval {
	job := entry.Selection
	address := job.Key.Address
	address.EnvironmentID = "ien-00000000000000031"
	scope := dborderowner.Scope{InstallationID: job.Key.InstallationID, Address: address}
	ns := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: uuid.NewString()}
	database := dbordereffect.CNPGMigrationDatabase{
		Order:     dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "postgres"}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
		Namespace: ns,
		Resources: dborderowner.Resources{ClusterID: ns.ClusterID, NamespaceUID: ns.NamespaceUID,
			DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, "postgres"),
		RegisteredVersion: databaseidentity.RegisteredVersion(expires.Add(-2 * time.Minute)), SourceRevision: "1",
		SourceDigest: planDigest("a"), ProviderPlanDigest: planDigest("b"),
	}
	return dbordereffect.CNPGMigrationApproval{
		Target: dbordereffect.CNPGMigrationTarget{Job: dbordereffect.CNPGMigrationJob{
			Key: job.Key, Gate: job.Gate, DefinitionDigest: entry.DefinitionDigest, SpecDigest: entry.SnapshotDigest, ImageDigest: entry.Plan.ImageDigest,
		}, Database: database},
		SubjectID: "user:usr00000000000000001", DecisionID: uuid.NewString(),
		IssuedAt: expires.Add(-time.Minute - time.Second), ExpiresAt: expires,
	}
}

func signJobMigrationTestApproval(t *testing.T, approval dbordereffect.CNPGMigrationApproval) JobMigrationApprovalEvidence {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	selection, raw, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, ed25519.Sign(key, message))
	if err != nil {
		t.Fatal(err)
	}
	return JobMigrationApprovalEvidence{Selection: selection, Receipt: raw}
}

func attachJobMigrationTestApproval(t *testing.T, entry ApprovedJobPlan, permit JobMigrationApprovalEvidence) ApprovedJobPlan {
	t.Helper()
	profile, err := effectreadback.SetProtectedJobMigrationApproval(entry.DeliveryProfile, permit.Selection, permit.Receipt, planDigest("5"), planDigest("4"))
	if err != nil {
		t.Fatal(err)
	}
	entry.DeliveryProfile = profile
	return entry
}
