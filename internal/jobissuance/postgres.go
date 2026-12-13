// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// Postgres uses the independent Job issuance login and WAL authority. It is
// scoped to the installed delivery slot, including when replaying a receipt.
type Postgres struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
	slot      Slot
}

func OpenPostgres(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority, slot Slot) (*Postgres, error) {
	if ctx == nil || config == nil || authority == nil || !slot.valid() {
		return nil, ErrUnavailable
	}
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validate := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return ErrUnavailable
		}
		if validate != nil {
			return validate(ctx, conn)
		}
		return nil
	}
	after := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if after != nil {
			if err := after(ctx, conn); err != nil {
				return err
			}
		}
		return admitPostgres(ctx, conn, slot)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return &Postgres{pool: pool, authority: authority, slot: slot}, nil
}

func (s *Postgres) Close() { s.pool.Close() }

const receiptColumns = `installation_id, attempt_id, account_id, project_id, application_id, environment_id,
	component_id, run_key, job_uid, pod_uid, metadata`

// Record confirms the exact immutable insertion or replay against the WAL
// authority. A lost commit acknowledgement can be retried using the same
// approved attempt and recovers the original database timestamp.
func (s *Postgres) Record(ctx context.Context, attempt Attempt) (Receipt, error) {
	if ctx == nil || s == nil || s.pool == nil || attempt.slot != s.slot || attempt.canonical == "" {
		return Receipt{}, ErrUnavailable
	}
	slot := attempt.slot
	var receipt Receipt
	var conflict bool
	err := store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const insert = `INSERT INTO iori_job_issuance.receipts (` + receiptColumns + `)
			VALUES ($1, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9::text::uuid, $10::text::uuid, $11)
			ON CONFLICT (installation_id, account_id, project_id, application_id, environment_id, component_id, attempt_id)
			DO NOTHING RETURNING receipt_digest, recorded_at`
		const readReplay = `SELECT receipt_digest, recorded_at, metadata = $11
			FROM ONLY iori_job_issuance.receipts WHERE installation_id = $1 AND attempt_id = $2::text::uuid
			AND account_id = $3 AND project_id = $4 AND application_id = $5 AND environment_id = $6
			AND component_id = $7 AND run_key = $8 AND job_uid = $9::text::uuid AND pod_uid = $10::text::uuid`
		args := []any{slot.InstallationID, attempt.attemptID, slot.AccountID, slot.ProjectID, slot.ApplicationID, slot.EnvironmentID,
			slot.ComponentID, attempt.runKey, attempt.jobUID, attempt.podUID, []byte(attempt.canonical)}
		err := tx.QueryRow(ctx, insert, args...).Scan(&receipt.Digest, &receipt.RecordedAt)
		if !errors.Is(err, pgx.ErrNoRows) {
			return true, err
		}
		// At Read Committed, this next statement sees the committed winner
		// of the unique index. Read it only at the exact authorized coordinates.
		var exact bool
		err = tx.QueryRow(ctx, readReplay, args...).Scan(&receipt.Digest, &receipt.RecordedAt, &exact)
		if errors.Is(err, pgx.ErrNoRows) {
			conflict = true
			return true, nil
		}
		conflict = !exact
		return true, err
	})
	if err != nil || ctx.Err() != nil {
		return Receipt{}, ErrUnavailable
	}
	if conflict {
		return Receipt{}, ErrConflict
	}
	if !receipt.Matches(attempt) {
		return Receipt{}, ErrUnavailable
	}
	receipt.RecordedAt = receipt.RecordedAt.UTC()
	return receipt, nil
}
