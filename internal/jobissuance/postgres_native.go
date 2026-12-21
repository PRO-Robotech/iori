// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativePostgres records Job Prepare receipts after the installed SQL
// authority joins the exact currently open run, sealed plan, and admitted Pod.
// Its database login has no direct receipt, plan or Job ledger data privileges.
type NativePostgres struct {
	pool *pgxpool.Pool
	wal  store.WALAuthority
}

var _ Recorder = (*NativePostgres)(nil)

func OpenNativePostgres(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*NativePostgres, error) {
	pool, scoped, err := openNativeReceiptPool(ctx, config, wal, store.ContractJobReceiptWrite)
	if err != nil {
		return nil, err
	}
	return &NativePostgres{pool: pool, wal: scoped}, nil
}

func openNativeReceiptPool(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority, contract store.DatabaseContract) (*pgxpool.Pool, store.WALAuthority, error) {
	if ctx == nil || config == nil || config.ConnConfig == nil || config.ConnConfig.User != contract.Login() ||
		config.ConnConfig.Database != "iori" || !allowedNativeStartup(config) {
		return nil, nil, ErrUnavailable
	}
	scoped, err := store.RequireDatabaseContract(wal, contract)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	config = config.Copy()
	validate := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := confirmPrimaryLogin(ctx, conn, contract.Login()); err != nil {
			return err
		}
		if err := conn.Exec(ctx, "SET search_path TO "+receiptSearchPath).Close(); err != nil {
			return ErrUnavailable
		}
		if validate != nil {
			return validate(ctx, conn)
		}
		return nil
	}
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		return authenticateNativeReceiptSession(ctx, conn, contract)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, ErrUnavailable
	}
	return pool, scoped, nil
}

func allowedNativeStartup(config *pgxpool.Config) bool {
	return config.BeforeConnect == nil && config.AfterConnect == nil && config.ConnConfig.AfterConnect == nil &&
		config.PrepareConn == nil && config.BeforeAcquire == nil && config.AfterRelease == nil && config.BeforeClose == nil &&
		installedTargetValidator(config.ConnConfig.ValidateConnect)
}

func (s *NativePostgres) Close() { s.pool.Close() }

func (s *NativePostgres) Record(ctx context.Context, attempt Attempt) (Receipt, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil || !attempt.slot.valid() || attempt.slot.InstallationID != "iori-mvp" ||
		len(attempt.canonical) > 16<<10 || attempt.canonical == "" || !jwsv1.ValidJTI(attempt.attemptID) {
		return Receipt{}, ErrUnavailable
	}
	var receipt Receipt
	err := store.WithWALLocalFlush(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const write = `SELECT receipt_digest, recorded_at FROM iori_job_issuance_native.record_native_receipt($1::bytea)`
		if err := tx.QueryRow(ctx, write, []byte(attempt.canonical)).Scan(&receipt.Digest, &receipt.RecordedAt); err != nil {
			return false, err
		}
		if !receipt.Matches(attempt) {
			return false, ErrUnavailable
		}
		return true, nil
	})
	if pgfault.Classify(err).Is(pgfault.Unique) {
		return Receipt{}, ErrConflict
	}
	if err != nil || ctx.Err() != nil {
		return Receipt{}, ErrUnavailable
	}
	receipt.RecordedAt = receipt.RecordedAt.UTC()
	return receipt, nil
}

func authenticateNativeReceiptSession(ctx context.Context, conn store.QueryRower, contract store.DatabaseContract) error {
	if store.AuthenticateJournalSession(ctx, conn, contract) != nil {
		return ErrUnavailable
	}
	return ctx.Err()
}
