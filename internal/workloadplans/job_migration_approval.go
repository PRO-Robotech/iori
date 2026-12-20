// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var (
	// ErrJobMigrationApprovalNotFound means the exact selection has no
	// stored approval in a WAL-confirmed snapshot.
	ErrJobMigrationApprovalNotFound = errors.New("Job migration approval not found")
	ErrJobMigrationApprovalExpired  = fmt.Errorf("%w: Job migration approval expired", jobledger.ErrDenied)
	ErrJobMigrationApprovalConflict = fmt.Errorf("%w: Job plan or migration approval is already saved", jobledger.ErrConflict)
)

// JobMigrationApprovalTarget is the Job definition independently resolved by
// the plan owner for the current, open assignment.
type JobMigrationApprovalTarget struct {
	Selection        JobPlanSelection
	DefinitionDigest string
}

func (t JobMigrationApprovalTarget) valid() bool {
	return t.Selection.valid() && jobPlanDigest.MatchString(t.DefinitionDigest)
}

// JobMigrationApprovalEvidence contains the public signed permit encoded by
// dbordereffect.EncodeCNPGMigrationApprovalReceipt. The Job migration authority
// verifies the signature and live Job, database and subject at credential issue.
type JobMigrationApprovalEvidence struct {
	Selection workloaddelivery.JobMigrationSelection
	Receipt   []byte
}

func (e JobMigrationApprovalEvidence) expiryFor(target JobMigrationApprovalTarget, now time.Time) (time.Time, error) {
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(e.Selection, e.Receipt)
	if err != nil {
		return time.Time{}, jobledger.ErrDenied
	}
	approval := receipt.Approval
	job := approval.Target.Job
	if job.Key != target.Selection.Key || job.Gate != target.Selection.Gate || job.DefinitionDigest != target.DefinitionDigest ||
		now.Before(approval.IssuedAt) {
		return time.Time{}, jobledger.ErrDenied
	}
	if !now.Before(approval.ExpiresAt) {
		return time.Time{}, ErrJobMigrationApprovalExpired
	}
	return approval.ExpiresAt, nil
}

const jobMigrationApprovalValues = `definition_digest, decision_id, approval_digest, receipt, expires_at`

// PutJobMigrationApproval commits the immutable permit for one Job. The plan
// and permit INSERT triggers serialize on the same coordinates. A retry must
// present the original permit and receives success after WAL confirmation.
func (s *JobPostgresStore) PutJobMigrationApproval(ctx context.Context, target JobMigrationApprovalTarget, evidence JobMigrationApprovalEvidence) error {
	if s == nil || s.pool == nil || ctx.Err() != nil {
		return jobledger.ErrUnavailable
	}
	if !target.valid() {
		return jobledger.ErrInvalid
	}
	if len(evidence.Receipt) > workloaddelivery.MaxJobMigrationApprovalBytes {
		return jobledger.ErrDenied
	}
	evidence.Receipt = bytes.Clone(evidence.Receipt)
	expires, err := evidence.expiryFor(target, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()

	var conflict bool
	err = store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const insert = `INSERT INTO iori_job_plan.migration_approvals (` + jobPlanKey + `, ` + jobMigrationApprovalValues + `)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
			ON CONFLICT DO NOTHING`
		args := append(target.Selection.args(), target.DefinitionDigest, evidence.Selection.DecisionID,
			evidence.Selection.ApprovalDigest, evidence.Receipt, expires)
		tag, err := tx.Exec(ctx, insert, args...)
		if err != nil || tag.RowsAffected() == 1 {
			return true, err
		}
		// Use a new statement snapshot after a competing insert commits.
		saved, err := findJobMigrationApproval(ctx, tx, target.Selection)
		if err != nil {
			return false, err
		}
		conflict = saved == nil || saved.definitionDigest != target.DefinitionDigest || saved.evidence.Selection != evidence.Selection ||
			!bytes.Equal(saved.evidence.Receipt, evidence.Receipt) || !saved.expiresAt.Equal(expires)
		return true, nil
	})
	if !time.Now().Before(expires) {
		return ErrJobMigrationApprovalExpired
	}
	if err != nil {
		return jobMigrationApprovalWriteError(err)
	}
	if ctx.Err() != nil {
		return jobledger.ErrUnavailable
	}
	if conflict {
		return ErrJobMigrationApprovalConflict
	}
	return nil
}

// ReadJobMigrationApproval uses the exact Job selection and only releases the
// immutable receipt after confirming its PostgreSQL snapshot and expiration.
func (s *JobPostgresStore) ReadJobMigrationApproval(ctx context.Context, target JobMigrationApprovalTarget) (JobMigrationApprovalEvidence, error) {
	var empty JobMigrationApprovalEvidence
	if s == nil || s.pool == nil || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	if !target.valid() {
		return empty, jobledger.ErrInvalid
	}
	var saved *storedJobMigrationApproval
	err := store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		saved, err = findJobMigrationApproval(ctx, tx, target.Selection)
		return true, err
	})
	if err != nil || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	if saved == nil {
		return empty, ErrJobMigrationApprovalNotFound
	}
	if saved.definitionDigest != target.DefinitionDigest {
		return empty, jobledger.ErrDenied
	}
	expires, err := saved.evidence.expiryFor(target, time.Now())
	if err != nil {
		return empty, err
	}
	if !expires.Equal(saved.expiresAt) {
		return empty, jobledger.ErrDenied
	}
	if !saved.readAt.Before(expires) {
		return empty, ErrJobMigrationApprovalExpired
	}
	return saved.evidence, nil
}

type storedJobMigrationApproval struct {
	evidence          JobMigrationApprovalEvidence
	definitionDigest  string
	expiresAt, readAt time.Time
}

func findJobMigrationApproval(ctx context.Context, tx pgx.Tx, selection JobPlanSelection) (*storedJobMigrationApproval, error) {
	const lookup = `SELECT ` + jobMigrationApprovalValues + `, pg_catalog.clock_timestamp()
		FROM ONLY iori_job_plan.migration_approvals WHERE ` + jobPlanPredicate
	var saved storedJobMigrationApproval
	err := tx.QueryRow(ctx, lookup, selection.args()...).Scan(&saved.definitionDigest, &saved.evidence.Selection.DecisionID,
		&saved.evidence.Selection.ApprovalDigest, &saved.evidence.Receipt, &saved.expiresAt, &saved.readAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !validApprovalTime(saved.expiresAt) || !validApprovalTime(saved.readAt) {
		return nil, jobledger.ErrUnavailable
	}
	return &saved, nil
}

func jobMigrationApprovalWriteError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" {
		switch pgErr.ConstraintName {
		case "migration_approval_plan_conflict":
			return ErrJobMigrationApprovalConflict
		case "migration_approval_expired":
			return ErrJobMigrationApprovalExpired
		}
	}
	return jobledger.ErrUnavailable
}
