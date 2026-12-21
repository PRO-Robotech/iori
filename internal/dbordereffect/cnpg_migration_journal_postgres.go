// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// CNPGMigrationLeasePostgres persists only the coordinates required to fence
// an approved migration. OpenBao owns the credential and the tenant owns DDL.
type CNPGMigrationLeasePostgres struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

var _ CNPGMigrationLeaseJournal = (*CNPGMigrationLeasePostgres)(nil)

func OpenCNPGMigrationLeasePostgres(ctx context.Context, cfg *pgxpool.Config, authority store.WALAuthority) (*CNPGMigrationLeasePostgres, error) {
	return openMigrationJournal(ctx, cfg, authority, store.ContractJobMigration)
}

// CNPGMigrationLeaseReaderPostgres is the independent OpenBao stage issuer's
// view of the journal. Its login has no transition or enumeration privilege.
type CNPGMigrationLeaseReaderPostgres struct {
	journal *CNPGMigrationLeasePostgres
}

func OpenCNPGMigrationLeaseReaderPostgres(ctx context.Context, cfg *pgxpool.Config, authority store.WALAuthority) (*CNPGMigrationLeaseReaderPostgres, error) {
	j, err := openMigrationJournal(ctx, cfg, authority, store.ContractJobMigrationReader)
	if err != nil {
		return nil, err
	}
	return &CNPGMigrationLeaseReaderPostgres{journal: j}, nil
}

func (s *CNPGMigrationLeaseReaderPostgres) Close() { s.journal.Close() }

func openMigrationJournal(ctx context.Context, cfg *pgxpool.Config, authority store.WALAuthority, contract store.DatabaseContract) (*CNPGMigrationLeasePostgres, error) {
	if ctx == nil || cfg == nil || cfg.ConnConfig == nil || cfg.ConnConfig.User != contract.Login() ||
		cfg.ConnConfig.Database != "iori" || cfg.BeforeConnect != nil || cfg.AfterConnect != nil || cfg.ConnConfig.AfterConnect != nil ||
		cfg.PrepareConn != nil || cfg.BeforeAcquire != nil || cfg.AfterRelease != nil || cfg.BeforeClose != nil {
		return nil, dborderowner.ErrUnavailable
	}
	scoped, err := store.RequireDatabaseContract(authority, contract)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	cfg = cfg.Copy()
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if _, err := conn.Exec(ctx, "SET search_path TO pg_catalog, pg_temp"); err != nil {
			return dborderowner.ErrUnavailable
		}
		if err := store.AuthenticateJournalSession(ctx, conn, contract); err != nil {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return &CNPGMigrationLeasePostgres{pool: pool, authority: scoped}, nil
}

func (s *CNPGMigrationLeasePostgres) Close() { s.pool.Close() }

func (s *CNPGMigrationLeaseReaderPostgres) ReadLease(ctx context.Context, q CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	if s == nil || s.journal == nil {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
	}
	return readCNPGMigrationLease(ctx, s.journal.pool, s.journal.authority, q,
		`SELECT lease_version,lease_phase,lease_oid FROM iori_job_migration.read_lease($1)`)
}

func readCNPGMigrationLease(ctx context.Context, pool *pgxpool.Pool, authority store.WALAuthority, q CNPGMigrationLeaseRequest,
	query string,
) (CNPGMigrationLeaseRecord, error) {
	var empty CNPGMigrationLeaseRecord
	if pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if !q.Valid() {
		return empty, dborderowner.ErrDenied
	}
	encoded, err := json.Marshal(q)
	if err != nil || len(encoded) >= 16384 {
		return empty, dborderowner.ErrDenied
	}
	var version, oid int64
	var phase string
	err = store.WithWALLocalFlush(ctx, pool, authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, query, pgx.QueryExecModeDescribeExec, encoded).Scan(&version, &phase, &oid)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, dborderowner.ErrDenied
		}
		return true, err
	})
	if errors.Is(err, dborderowner.ErrDenied) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil || oid < 0 || oid > math.MaxUint32 {
		return empty, dborderowner.ErrUnavailable
	}
	record := CNPGMigrationLeaseRecord{Request: q, Version: version, Phase: CNPGMigrationLeasePhase(phase), LoginOID: uint32(oid)}
	if !record.Valid() {
		return empty, dborderowner.ErrUnavailable
	}
	return record, nil
}

func (s *CNPGMigrationLeasePostgres) Reserve(ctx context.Context, q CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	return s.transition(ctx, "reserve", CNPGMigrationLeaseRecord{Request: q}, 0)
}
func (s *CNPGMigrationLeasePostgres) ConfirmIssued(ctx context.Context, r CNPGMigrationLeaseRecord, oid uint32) (CNPGMigrationLeaseRecord, error) {
	return s.confirmIssued(ctx, r, oid, nil)
}

// ConfirmIssuedWithNetworkIntent commits the issued lease and the controller's
// public witness in one WAL-confirmed transaction. The witness contains no
// credential and the first receipt for an exact Job and Pod is retained.
func (s *CNPGMigrationLeasePostgres) ConfirmIssuedWithNetworkIntent(ctx context.Context, r CNPGMigrationLeaseRecord,
	oid uint32, intent json.RawMessage,
) (CNPGMigrationLeaseRecord, error) {
	if len(intent) >= 16384 || !json.Valid(intent) {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	return s.confirmIssued(ctx, r, oid, intent)
}

func (s *CNPGMigrationLeasePostgres) confirmIssued(ctx context.Context, r CNPGMigrationLeaseRecord,
	oid uint32, intent json.RawMessage,
) (CNPGMigrationLeaseRecord, error) {
	if !r.Valid() || oid == 0 || (r.Phase != CNPGMigrationReserved && r.Phase != CNPGMigrationIssued) ||
		(r.Phase == CNPGMigrationIssued && r.LoginOID != oid) {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	return s.transitionWithNetworkIntent(ctx, "issue", r, oid, intent)
}
func (s *CNPGMigrationLeasePostgres) BeginRevoke(ctx context.Context, q CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	return s.transition(ctx, "close", CNPGMigrationLeaseRecord{Request: q}, 0)
}
func (s *CNPGMigrationLeasePostgres) FinishRevoke(ctx context.Context, r CNPGMigrationLeaseRecord) error {
	if !r.Valid() || r.Phase != CNPGMigrationClosing {
		return dborderowner.ErrDenied
	}
	_, err := s.transition(ctx, "retire", r, 0)
	return err
}

func (s *CNPGMigrationLeasePostgres) transition(ctx context.Context, op string, r CNPGMigrationLeaseRecord, oid uint32) (CNPGMigrationLeaseRecord, error) {
	return s.transitionWithNetworkIntent(ctx, op, r, oid, nil)
}

func (s *CNPGMigrationLeasePostgres) transitionWithNetworkIntent(ctx context.Context, op string,
	r CNPGMigrationLeaseRecord, oid uint32, intent json.RawMessage,
) (CNPGMigrationLeaseRecord, error) {
	var empty CNPGMigrationLeaseRecord
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if !r.Request.Valid() {
		return empty, dborderowner.ErrDenied
	}
	encoded, err := json.Marshal(r.Request)
	if err != nil || len(encoded) >= 16384 {
		return empty, dborderowner.ErrDenied
	}
	var version, loginOID int64
	var phase string
	err = store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const call = `SELECT new_version,new_phase,new_oid FROM iori_job_migration.transition($1,$2,$3,$4,$5)`
		err := tx.QueryRow(ctx, call, op, encoded, r.Version, int64(r.LoginOID), int64(oid)).Scan(&version, &phase, &loginOID)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, dborderowner.ErrDenied
		}
		if err != nil || intent == nil {
			return err == nil, err
		}
		if phase != string(CNPGMigrationIssued) || loginOID != int64(oid) {
			return false, dborderowner.ErrDenied
		}
		var saved bool
		if err := tx.QueryRow(ctx, `SELECT iori_job_migration.remember_network($1,$2,$3,$4)`,
			encoded, intent, version, loginOID).Scan(&saved); err != nil {
			return false, err
		}
		if !saved {
			return false, dborderowner.ErrDenied
		}
		return true, nil
	})
	if errors.Is(err, dborderowner.ErrDenied) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil || loginOID < 0 || loginOID > math.MaxUint32 {
		return empty, dborderowner.ErrUnavailable
	}
	got := CNPGMigrationLeaseRecord{Request: r.Request, Version: version, Phase: CNPGMigrationLeasePhase(phase), LoginOID: uint32(loginOID)}
	if !got.Valid() {
		return empty, dborderowner.ErrUnavailable
	}
	// A remote WAL confirmation can outlast the remaining login lifetime.
	if (op == "reserve" || op == "issue") && !time.Now().Before(got.Request.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	return got, nil
}

func (s *CNPGMigrationLeasePostgres) FindRevocable(ctx context.Context, limit int) ([]CNPGMigrationLeaseRequest, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if limit < 1 || limit > CNPGMigrationReconcileLimit {
		return nil, dborderowner.ErrDenied
	}
	result := make([]CNPGMigrationLeaseRequest, 0, limit)
	err := store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, `SELECT * FROM iori_job_migration.revocable($1)`, limit)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return false, err
			}
			var q CNPGMigrationLeaseRequest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if len(result) >= limit || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.Valid() {
				return false, dborderowner.ErrUnavailable
			}
			result = append(result, q)
		}
		return true, rows.Err()
	})
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return result, nil
}
