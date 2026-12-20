// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

type CNPGMigrationPendingHolderStage struct {
	DecisionID   string
	Lease        CNPGMigrationLeaseRecord
	RecipientUID string
}

// ConfirmHolderStageSource checks the exact execute-only contract before the
// OpenBao controller starts using it to authorize temporary native roles.
func (r *CNPGMigrationLeaseReaderPostgres) ConfirmHolderStageSource(ctx context.Context) error {
	if r == nil || r.journal == nil || ctx == nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	const check = `
SELECT current_database() = 'iori' AND session_user = current_user AND current_user = 'iori_job_migration_reader'
   AND NOT pg_is_in_recovery() AND pg_has_role(login.oid, reader.oid, 'USAGE') AND NOT pg_has_role(login.oid, ns.nspowner, 'MEMBER')
   AND has_schema_privilege(login.oid, ns.oid, 'USAGE') AND NOT has_schema_privilege(login.oid, ns.oid, 'CREATE')
   AND NOT has_schema_privilege(login.oid, queue.relnamespace, 'USAGE')
   AND NOT has_table_privilege(login.oid, queue.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
   AND NOT has_any_column_privilege(login.oid, queue.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
   AND (SELECT count(*) FROM pg_proc WHERE pronamespace = ns.oid) = 1
   AND fn.proowner = ns.nspowner AND fn.prosecdef AND fn.proisstrict AND fn.provolatile = 'v' AND fn.proretset AND fn.prokind = 'f'
   AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
   AND encode(sha256(convert_to(fn.prosrc, 'UTF8')), 'hex') = '114ba81f76f3ec9551b95aeb63842d63992769c5252eaf48d14bb04c3f43cb6c'
   AND has_function_privilege(login.oid, fn.oid, 'EXECUTE')
   AND NOT EXISTS (SELECT FROM aclexplode(coalesce(fn.proacl, acldefault('f', fn.proowner))) acl
        WHERE acl.grantee <> ns.nspowner AND (acl.grantee <> reader.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
FROM pg_namespace ns
JOIN pg_roles owner ON owner.oid = ns.nspowner AND owner.rolname = 'iori_job_migration_owner' AND NOT owner.rolcanlogin
JOIN pg_roles reader ON reader.rolname = 'iori_job_migration_read' AND NOT reader.rolcanlogin
JOIN pg_roles login ON login.rolname = session_user
JOIN pg_proc fn ON fn.pronamespace = ns.oid AND fn.oid = to_regprocedure('iori_job_migration_holder_stage.pending(uuid,integer,numeric)')
JOIN pg_namespace broker ON broker.nspname = 'iori_job_migration_broker' AND broker.nspowner = owner.oid
JOIN pg_class queue ON queue.relnamespace = broker.oid AND queue.relname = 'work' AND queue.relowner = owner.oid
WHERE ns.nspname = 'iori_job_migration_holder_stage'`
	var valid bool
	if err := r.journal.pool.QueryRow(ctx, check).Scan(&valid); err != nil || !valid {
		return dborderowner.ErrUnavailable
	}
	return nil
}

// PendingHolderStages gives the installed OpenBao controller a bounded view of
// live work. It reads no approval receipt, Pod data or staged password.
func (r *CNPGMigrationLeaseReaderPostgres) PendingHolderStages(ctx context.Context, after string, limit int) ([]CNPGMigrationPendingHolderStage, error) {
	if r == nil || r.journal == nil || ctx == nil || ctx.Err() != nil || limit < 1 || limit > 16 || (after != "" && !jwsv1.ValidJTI(after)) {
		return nil, dborderowner.ErrUnavailable
	}
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	var out []CNPGMigrationPendingHolderStage
	const query = `SELECT decision_id::text, lease, recipient_uid::text FROM iori_job_migration_holder_stage.pending($1::text::uuid,$2,$3::text::numeric)`
	err := store.WithWALApproval(ctx, r.journal.pool, r.journal.authority, pgx.ReadCommitted, pgx.ReadOnly,
		func(tx pgx.Tx, approved store.WALApproval) (bool, error) {
			rows, err := tx.Query(ctx, query, after, limit, strconv.FormatUint(approved.Generation, 10))
			if err != nil {
				return false, err
			}
			defer rows.Close()
			for rows.Next() {
				var result CNPGMigrationPendingHolderStage
				var raw json.RawMessage
				if err := rows.Scan(&result.DecisionID, &raw, &result.RecipientUID); err != nil {
					return false, err
				}
				if json.Unmarshal(raw, &result.Lease) != nil || !result.Lease.Valid() ||
					result.Lease.Phase != CNPGMigrationReserved || result.Lease.Request.Key.DecisionID != result.DecisionID ||
					!jwsv1.ValidJTI(result.RecipientUID) || len(out) == limit {
					return false, dborderowner.ErrUnavailable
				}
				out = append(out, result)
			}
			return true, rows.Err()
		})
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return out, nil
}
