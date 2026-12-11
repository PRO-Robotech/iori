// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ConfirmReadiness verifies the read-only registry session and its independent
// WAL boundary before the metadata listener starts accepting requests.
func (r *MetadataReader) ConfirmReadiness(ctx context.Context) error {
	if r == nil || r.store == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	_, err := transact(ctx, r.store, pgx.ReadOnly, func(tx pgx.Tx) (struct{}, error) {
		const query = `SELECT iori_db_order.scope_matches($1,$2,$3,$4,$5)
			AND pg_catalog.row_security_active('iori_db_order.orders'::pg_catalog.regclass)
			AND pg_catalog.row_security_active('iori_db_order.resources'::pg_catalog.regclass)
			AND pg_catalog.row_security_active('iori_db_order.publications'::pg_catalog.regclass)`
		var scoped bool
		if err := tx.QueryRow(ctx, query, scopeArgs(r.store.config.Scope)...).Scan(&scoped); err != nil || !scoped {
			return struct{}{}, ErrUnavailable
		}
		return struct{}{}, nil
	})
	return err
}
