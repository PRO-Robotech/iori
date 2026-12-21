// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrMigrationBrokerWorkConflict = errors.New("conflicting migration broker work")

type MigrationBrokerWork struct {
	Intent, Result json.RawMessage
	Worker, Claim  string
	ClaimUntil     time.Time
}

type MigrationBrokerWorkStore struct {
	pool *pgxpool.Pool
	wal  WALAuthority
}

func NewMigrationBrokerWorkStore(ctx context.Context, pool *pgxpool.Pool, wal WALAuthority) (*MigrationBrokerWorkStore, error) {
	if ctx == nil || ctx.Err() != nil || pool == nil || wal == nil || pool.Config().ConnConfig.User != "iori_api" {
		return nil, ErrWALUnavailable
	}
	return &MigrationBrokerWorkStore{pool: pool, wal: wal}, nil
}

func (s *MigrationBrokerWorkStore) Submit(ctx context.Context, intent json.RawMessage) error {
	return s.write(ctx, `SELECT iori_job_migration_broker.submit($2::jsonb, iori_job_migration_access.broker($1::text::numeric))`, intent)
}

func (s *MigrationBrokerWorkStore) Read(ctx context.Context, intent json.RawMessage) (*MigrationBrokerWork, error) {
	return s.query(ctx, `iori_job_migration_broker.read($1::jsonb, iori_job_migration_access.broker($2::text::numeric))`, pgx.ReadOnly, intent)
}

func (s *MigrationBrokerWorkStore) Claim(ctx context.Context, worker, claim string) (*MigrationBrokerWork, error) {
	return s.query(ctx, `iori_job_migration_broker.claim($1::text::uuid, $2::text::uuid, iori_job_migration_access.broker($3::text::numeric))`, pgx.ReadWrite, worker, claim)
}

func (s *MigrationBrokerWorkStore) ReadClaim(ctx context.Context, intent json.RawMessage, worker, claim string) (*MigrationBrokerWork, error) {
	return s.query(ctx, `iori_job_migration_broker.read_claim($1::jsonb, $2::text::uuid, $3::text::uuid, iori_job_migration_access.broker($4::text::numeric))`,
		pgx.ReadOnly, intent, worker, claim)
}

func (s *MigrationBrokerWorkStore) Complete(ctx context.Context, intent json.RawMessage, worker, claim string, result json.RawMessage) error {
	const complete = `SELECT iori_job_migration_broker.complete($2::jsonb, $3::text::uuid, $4::text::uuid, iori_job_migration_access.broker($1::text::numeric), $5::jsonb)`
	return s.write(ctx, complete, intent, worker, claim, result)
}

func (s *MigrationBrokerWorkStore) write(ctx context.Context, query string, args ...any) error {
	return WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var accepted bool
		generation := strconv.FormatUint(approved.Generation, 10)
		bound := append([]any{pgx.QueryExecModeDescribeExec, generation}, args...)
		if err := tx.QueryRow(ctx, query, bound...).Scan(&accepted); err != nil {
			return false, ErrWALUnavailable
		}
		if !accepted {
			return false, ErrMigrationBrokerWorkConflict
		}
		return true, nil
	})
}

func (s *MigrationBrokerWorkStore) query(ctx context.Context, call string, mode pgx.TxAccessMode, args ...any) (*MigrationBrokerWork, error) {
	const fields = `SELECT intent, result, coalesce(worker::text, ''), coalesce(claim::text, ''), claim_until FROM `
	var out *MigrationBrokerWork
	err := WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, mode, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var row MigrationBrokerWork
		var until *time.Time
		bound := append(append([]any{pgx.QueryExecModeDescribeExec}, args...), strconv.FormatUint(approved.Generation, 10))
		err := tx.QueryRow(ctx, fields+call, bound...).Scan(&row.Intent, &row.Result, &row.Worker, &row.Claim, &until)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, ErrWALUnavailable
		}
		if until != nil {
			row.ClaimUntil = until.UTC()
		}
		out = &row
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
