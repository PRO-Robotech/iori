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
	if ctx == nil || ctx.Err() != nil || pool == nil || wal == nil {
		return nil, ErrWALUnavailable
	}
	const check = `
WITH expected(signature, digest, can_execute, volatile, returns_set) AS (
    VALUES
    ('live(iori_job_migration_observation.requests,timestamptz)', '04e0f98e2485495763479414fe31c4ee02beb90226a4deba45f70d3b6bfe0d54', false, 's', false),
    ('submit(text,uuid,timestamptz,timestamptz,numeric,bytea)', '113be03be048b2274554ffdd0e9b2989022adece1a0d91fc8c09b99bea3f01a6', true, 'v', false),
    ('read(text,uuid,numeric)', '39e2ba674b8bbdf74f8db3ee601a9de1b44e9ea40dc5532db840d69337d1811a', true, 'v', true),
    ('claim(text,uuid,numeric)', '4ed6dc9c0119a027cb9fd97b2663ffa59812cd05384c65ec9b0795e5e2ad85d2', true, 'v', true),
    ('complete(text,uuid,uuid,numeric,bytea,bytea,timestamptz)', '7242a51397339b93de8c64198fe99e149ef72820209ebe2539c176317f772904', true, 'v', false)
)
SELECT current_database() = 'iori' AND session_user = current_user AND current_user = 'iori_api' AND NOT pg_is_in_recovery()
   AND has_schema_privilege(login.oid, ns.oid, 'USAGE') AND NOT has_schema_privilege(login.oid, ns.oid, 'CREATE')
   AND NOT pg_has_role(login.oid, ns.nspowner, 'MEMBER')
   AND journal.relkind = 'r' AND journal.relpersistence = 'p' AND journal.relowner = ns.nspowner
   AND NOT has_table_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
   AND NOT has_any_column_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
   AND (SELECT count(*) FROM pg_proc WHERE pronamespace = ns.oid) = (SELECT count(*) FROM expected)
   AND (SELECT count(*) FROM expected AS e
        JOIN pg_proc AS fn ON fn.oid = to_regprocedure(ns.nspname || '.' || e.signature)
        WHERE fn.pronamespace = ns.oid AND fn.proowner = ns.nspowner AND fn.prosecdef = e.can_execute AND fn.proisstrict
          AND fn.provolatile::text = e.volatile AND fn.proretset = e.returns_set AND fn.prokind = 'f'
          AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(fn.prosrc, 'UTF8')), 'hex') = e.digest
          AND has_function_privilege(login.oid, fn.oid, 'EXECUTE') = e.can_execute
          AND NOT EXISTS (
              SELECT FROM aclexplode(coalesce(fn.proacl, acldefault('f', fn.proowner))) AS acl
              WHERE acl.grantee <> ns.nspowner AND
                 (NOT e.can_execute OR acl.grantee <> login.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
       ) = (SELECT count(*) FROM expected)
FROM pg_namespace AS ns
JOIN pg_roles AS owner ON owner.oid = ns.nspowner AND owner.rolname = 'iori_job_migration_owner' AND NOT owner.rolcanlogin
JOIN pg_class AS journal ON journal.relnamespace = ns.oid AND journal.relname = 'requests'
JOIN pg_roles AS login ON login.rolname = session_user
WHERE ns.nspname = 'iori_job_migration_observation'`
	var valid bool
	if err := pool.QueryRow(ctx, check).Scan(&valid); err != nil || !valid {
		return nil, ErrWALUnavailable
	}
	return &MigrationJobObservationStore{pool: pool, wal: wal}, nil
}

func (s *MigrationJobObservationStore) Submit(ctx context.Context, record MigrationJobObservationRecord) error {
	if !jwsv1.ValidJTI(record.Nonce) || len(record.Request) == 0 || len(record.Request) > 8192 ||
		record.RequestedAt.IsZero() || !record.RequestedAt.Before(record.Deadline) ||
		record.Deadline.Sub(record.RequestedAt) > 3*time.Second {
		return ErrMigrationJobObservationConflict
	}
	ctx, stop := context.WithDeadline(ctx, record.Deadline)
	defer stop()
	const query = `SELECT iori_job_migration_observation.submit('iori-mvp', $1::text::uuid, $2, $3, $4::text::numeric, $5)`
	return s.write(ctx, query, func(generation string) []any {
		return []any{record.Nonce, record.RequestedAt, record.Deadline, generation, record.Request}
	})
}

func (s *MigrationJobObservationStore) Read(ctx context.Context, nonce string) (*MigrationJobObservationRecord, error) {
	const query = `iori_job_migration_observation.read('iori-mvp', $1::text::uuid, $2::text::numeric)`
	return s.query(ctx, query, nonce, pgx.ReadOnly)
}

func (s *MigrationJobObservationStore) Claim(ctx context.Context, worker string) (*MigrationJobObservationRecord, error) {
	const query = `iori_job_migration_observation.claim('iori-mvp', $1::text::uuid, $2::text::numeric)`
	return s.query(ctx, query, worker, pgx.ReadWrite)
}

func (s *MigrationJobObservationStore) query(ctx context.Context, call, key string, mode pgx.TxAccessMode) (*MigrationJobObservationRecord, error) {
	if !jwsv1.ValidJTI(key) {
		return nil, ErrMigrationJobObservationConflict
	}
	const columns = `SELECT nonce::text, coalesce(worker::text, ''), started_at, deadline, claimed_at, result_until, request, result FROM `
	var result *MigrationJobObservationRecord
	err := WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, mode, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var record MigrationJobObservationRecord
		var claimed, until *time.Time
		err := tx.QueryRow(ctx, columns+call, key, strconv.FormatUint(approved.Generation, 10)).Scan(&record.Nonce, &record.Worker,
			&record.RequestedAt, &record.Deadline, &claimed, &until, &record.Request, &record.Result)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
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
	const query = `SELECT iori_job_migration_observation.complete('iori-mvp', $1::text::uuid, $2::text::uuid, $3::text::numeric, $4, $5, $6)`
	return s.write(ctx, query, func(generation string) []any {
		return []any{record.Nonce, record.Worker, generation, record.Request, record.Result, record.ValidUntil}
	})
}

func (s *MigrationJobObservationStore) write(ctx context.Context, query string, args func(string) []any) error {
	return WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var accepted bool
		if err := tx.QueryRow(ctx, query, args(strconv.FormatUint(approved.Generation, 10))...).Scan(&accepted); err != nil {
			return false, err
		}
		if !accepted {
			return false, ErrMigrationJobObservationConflict
		}
		return true, nil
	})
}
