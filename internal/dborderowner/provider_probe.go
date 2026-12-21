// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const DatabaseProviderProbeLifetime = 3 * time.Second

// ConfirmProviderWriter checks the current writer session, including effective
// journal INSERT rights, and confirms its read boundary through independent WAL.
// All queries run in one read-only snapshot and only inspect catalogs and the
// session's scope enrollment. A metadata session does not satisfy the check.
func (s *Store) ConfirmProviderWriter(ctx context.Context, scope Scope) error {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil || scope != s.config.Scope {
		return ErrUnavailable
	}
	_, err := transact(ctx, s, pgx.ReadOnly, func(tx pgx.Tx) (struct{}, error) {
		if err := authorizeRegistrySession(ctx, tx.Conn(), scope, false); err != nil {
			return struct{}{}, err
		}
		if err := checkEffectFenceRole(ctx, tx); err != nil {
			return struct{}{}, err
		}

		// The native writer supplies all columns except those populated by
		// PostgreSQL, including the nullable cnpg_attempt_id.
		const query = `SELECT pg_catalog.current_setting('transaction_read_only') = 'on'
			AND count(*) = 11 AND bool_and(pg_catalog.row_security_active(rel.oid)
				AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = rel.oid AND col.attnum > 0 AND NOT col.attisdropped
					AND (rel.relname, col.attname) NOT IN (('orders','accepted_at'), ('publications','published_at'),
						('effect_plans','frozen_at'), ('effect_binding_claims','claimed_at'), ('effect_binding_issuances','recorded_at'),
						('effect_cnpg_create_claims','previous_generation'), ('effect_cnpg_create_claims','reserved_at'),
						('effect_cnpg_create_retirements','retired_at'), ('effect_dispatches','consumed_at'),
						('effect_resolutions','resolved_at'), ('effect_closures','closed_at'))
					AND NOT pg_catalog.has_column_privilege(session_user, rel.oid, col.attnum, 'INSERT')))
			FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
			WHERE ns.nspname = 'iori_db_order' AND rel.relname IN ('orders','resources','publications','effect_plans',
				'effect_binding_claims','effect_binding_issuances','effect_cnpg_create_claims','effect_cnpg_create_retirements',
				'effect_dispatches','effect_resolutions','effect_closures')`
		var allowed bool
		if err := tx.QueryRow(ctx, query).Scan(&allowed); err != nil || !allowed {
			return struct{}{}, ErrUnavailable
		}
		return struct{}{}, nil
	})
	return err
}
