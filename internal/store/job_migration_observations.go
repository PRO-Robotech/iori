// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var ErrMigrationJobObservationConflict = errors.New("conflicting migration Job observation")

type MigrationJobObservationRecord struct {
	Nonce, Worker                                string
	RequestedAt, Deadline, ClaimedAt, ValidUntil time.Time
	Request, Result                              []byte
}

type MigrationJobObservationStore struct {
	pool *pgxpool.Pool
	wal  WALAuthority
}

// NewMigrationJobObservationStore uses the existing API login and the same WAL
// generation as the job migration lease. Its functions expose no table ACL.
func NewMigrationJobObservationStore(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority) (*MigrationJobObservationStore, error) {
	if ctx == nil || ctx.Err() != nil || pool == nil || wal == nil || pool.Config().ConnConfig.User != "iori_api" {
		return nil, ErrWALUnavailable
	}
	return &MigrationJobObservationStore{pool: pool, wal: wal}, nil
}

const migrationObservationSchema = "iori_job_migration_observation"

func (s *MigrationJobObservationStore) Submit(ctx context.Context, record MigrationJobObservationRecord) error {
	if !jwsv1.ValidJTI(record.Nonce) || len(record.Request) == 0 || len(record.Request) > 8192 ||
		record.RequestedAt.IsZero() || !record.RequestedAt.Before(record.Deadline) ||
		record.Deadline.Sub(record.RequestedAt) > 3*time.Second {
		return ErrMigrationJobObservationConflict
	}
	ctx, stop := context.WithDeadline(ctx, record.Deadline)
	defer stop()
	const call = `(iori_job_migration_access.observation('iori-mvp'::text), $1::text::uuid, $2::timestamptz, $3::timestamptz, $4::text::numeric, $5::bytea)`
	return s.write(ctx, "submit", call, func(generation string) []any {
		return []any{record.Nonce, record.RequestedAt, record.Deadline, generation, record.Request}
	})
}

func (s *MigrationJobObservationStore) Read(ctx context.Context, nonce string) (*MigrationJobObservationRecord, error) {
	return s.query(ctx, "read", nonce, pgx.ReadOnly)
}

func (s *MigrationJobObservationStore) Claim(ctx context.Context, worker string) (*MigrationJobObservationRecord, error) {
	return s.query(ctx, "claim", worker, pgx.ReadWrite)
}

func (s *MigrationJobObservationStore) query(ctx context.Context, operation, key string, mode pgx.TxAccessMode) (*MigrationJobObservationRecord, error) {
	if !jwsv1.ValidJTI(key) {
		return nil, ErrMigrationJobObservationConflict
	}
	const columns = `SELECT nonce::text, coalesce(worker::text, ''), started_at, deadline, claimed_at, result_until, request, result FROM `
	const call = `(iori_job_migration_access.observation('iori-mvp'::text), $1::text::uuid, $2::text::numeric)`
	var result *MigrationJobObservationRecord
	err := WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, mode, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var record MigrationJobObservationRecord
		var claimed, until *time.Time
		query := columns + migrationObservationSchema + "." + operation + call
		err := tx.QueryRow(ctx, query, pgx.QueryExecModeExec, key, strconv.FormatUint(approved.Generation, 10)).Scan(&record.Nonce, &record.Worker,
			&record.RequestedAt, &record.Deadline, &claimed, &until, &record.Request, &record.Result)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, ErrWALUnavailable
		}
		if claimed != nil {
			record.ClaimedAt = claimed.UTC()
		}
		if until != nil {
			record.ValidUntil = until.UTC()
		}
		result = &record
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *MigrationJobObservationStore) Complete(ctx context.Context, record MigrationJobObservationRecord) error {
	if !jwsv1.ValidJTI(record.Nonce) || !jwsv1.ValidJTI(record.Worker) || len(record.Request) == 0 || len(record.Request) > 8192 ||
		len(record.Result) == 0 || len(record.Result) > 4096 || !time.Now().Before(record.ValidUntil) {
		return ErrMigrationJobObservationConflict
	}
	ctx, stop := context.WithDeadline(ctx, record.ValidUntil)
	defer stop()
	const call = `(iori_job_migration_access.observation('iori-mvp'::text), $1::text::uuid, $2::text::uuid, $3::text::numeric, $4::bytea, $5::bytea, $6::timestamptz)`
	return s.write(ctx, "complete", call, func(generation string) []any {
		return []any{record.Nonce, record.Worker, generation, record.Request, record.Result, record.ValidUntil}
	})
}

func (s *MigrationJobObservationStore) write(ctx context.Context, operation, call string, args func(string) []any) error {
	return WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var accepted bool
		query := `SELECT ` + migrationObservationSchema + "." + operation + call
		bound := append([]any{pgx.QueryExecModeExec}, args(strconv.FormatUint(approved.Generation, 10))...)
		if err := tx.QueryRow(ctx, query, bound...).Scan(&accepted); err != nil {
			return false, ErrWALUnavailable
		}
		if !accepted {
			return false, ErrMigrationJobObservationConflict
		}
		return true, nil
	})
}
