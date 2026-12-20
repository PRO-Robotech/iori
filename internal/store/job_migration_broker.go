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
	if ctx == nil || ctx.Err() != nil || pool == nil || wal == nil {
		return nil, ErrWALUnavailable
	}
	const check = `
WITH expected(signature, digest, can_execute, volatile, returns_set) AS (
    VALUES
    ('current(iori_job_migration_broker.work,timestamptz,boolean)', '69ed64d98d4aa0b6698c90f03dbb74649d7bebb12ca90ba5201e7071656e1389', false, 's', false),
    ('submit(jsonb,numeric)', '9844f5133c9bc7d92bcce3afb50e8717444642926e91e0551f88c7b6b98e95dc', true, 'v', false),
    ('read(jsonb,numeric)', 'd9f47f1a65c1faa86f7213a08171d26c6798d9dc2ad83413083eaffe3f76693f', true, 'v', true),
    ('claim(uuid,uuid,numeric)', '2b5ee9c35c2d589d1de4b2028bfbe87497acba8d20b0507ff4da0ced38ea77de', true, 'v', true),
    ('read_claim(jsonb,uuid,uuid,numeric)', '05e49e82fea7b7a1d9195d1902aa3c6d432741c8736d7a1ae153714844dadf35', true, 'v', true),
    ('complete(jsonb,uuid,uuid,numeric,jsonb)', 'c2b2658769d50ba094625f719eb4a66d0b6e1fab785dd91f18ca799a2ab7e2f2', true, 'v', false)
)
SELECT current_database() = 'iori' AND session_user = current_user AND current_user = 'iori_api' AND NOT pg_is_in_recovery()
   AND has_schema_privilege(login.oid, ns.oid, 'USAGE') AND NOT has_schema_privilege(login.oid, ns.oid, 'CREATE')
   AND NOT pg_has_role(login.oid, ns.nspowner, 'MEMBER')
   AND work.relkind = 'r' AND work.relpersistence = 'p' AND work.relowner = ns.nspowner
   AND NOT has_table_privilege(login.oid, work.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
   AND NOT has_any_column_privilege(login.oid, work.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
   AND (SELECT count(*) FROM pg_proc WHERE pronamespace = ns.oid) = (SELECT count(*) FROM expected)
   AND (SELECT count(*) FROM expected e JOIN pg_proc fn ON fn.oid = to_regprocedure(ns.nspname || '.' || e.signature)
        WHERE fn.pronamespace = ns.oid AND fn.proowner = ns.nspowner AND fn.prosecdef = e.can_execute AND fn.proisstrict
          AND fn.provolatile::text = e.volatile AND fn.proretset = e.returns_set AND fn.prokind = 'f'
          AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
          AND encode(sha256(convert_to(fn.prosrc, 'UTF8')), 'hex') = e.digest
          AND has_function_privilege(login.oid, fn.oid, 'EXECUTE') = e.can_execute
          AND NOT EXISTS (
              SELECT FROM aclexplode(coalesce(fn.proacl, acldefault('f', fn.proowner))) acl
              WHERE acl.grantee <> ns.nspowner AND
                 (NOT e.can_execute OR acl.grantee <> login.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
       ) = (SELECT count(*) FROM expected)
FROM pg_namespace ns
JOIN pg_roles owner ON owner.oid = ns.nspowner AND owner.rolname = 'iori_job_migration_owner' AND NOT owner.rolcanlogin
JOIN pg_class work ON work.relnamespace = ns.oid AND work.relname = 'work'
JOIN pg_roles login ON login.rolname = session_user
WHERE ns.nspname = 'iori_job_migration_broker'`
	var valid bool
	if err := pool.QueryRow(ctx, check).Scan(&valid); err != nil || !valid {
		return nil, ErrWALUnavailable
	}
	return &MigrationBrokerWorkStore{pool: pool, wal: wal}, nil
}

func (s *MigrationBrokerWorkStore) Submit(ctx context.Context, intent json.RawMessage) error {
	return s.write(ctx, `SELECT iori_job_migration_broker.submit($2::jsonb, $1::text::numeric)`, intent)
}

func (s *MigrationBrokerWorkStore) Read(ctx context.Context, intent json.RawMessage) (*MigrationBrokerWork, error) {
	return s.query(ctx, `iori_job_migration_broker.read($1::jsonb, $2::text::numeric)`, pgx.ReadOnly, intent)
}

func (s *MigrationBrokerWorkStore) Claim(ctx context.Context, worker, claim string) (*MigrationBrokerWork, error) {
	return s.query(ctx, `iori_job_migration_broker.claim($1::text::uuid, $2::text::uuid, $3::text::numeric)`, pgx.ReadWrite, worker, claim)
}

func (s *MigrationBrokerWorkStore) ReadClaim(ctx context.Context, intent json.RawMessage, worker, claim string) (*MigrationBrokerWork, error) {
	return s.query(ctx, `iori_job_migration_broker.read_claim($1::jsonb, $2::text::uuid, $3::text::uuid, $4::text::numeric)`,
		pgx.ReadOnly, intent, worker, claim)
}

func (s *MigrationBrokerWorkStore) Complete(ctx context.Context, intent json.RawMessage, worker, claim string, result json.RawMessage) error {
	const complete = `SELECT iori_job_migration_broker.complete($2::jsonb, $3::text::uuid, $4::text::uuid, $1::text::numeric, $5::jsonb)`
	return s.write(ctx, complete, intent, worker, claim, result)
}

func (s *MigrationBrokerWorkStore) write(ctx context.Context, query string, args ...any) error {
	return WithWALApproval(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, approved WALApproval) (bool, error) {
		var accepted bool
		generation := strconv.FormatUint(approved.Generation, 10)
		bound := append([]any{generation}, args...)
		if err := tx.QueryRow(ctx, query, bound...).Scan(&accepted); err != nil {
			return false, err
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
		bound := append(args, strconv.FormatUint(approved.Generation, 10))
		err := tx.QueryRow(ctx, fields+call, bound...).Scan(&row.Intent, &row.Result, &row.Worker, &row.Claim, &until)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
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
