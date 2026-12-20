// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// CNPGMigrationNetworkRow ties a public controller locator to the immutable
// decision that issued the lease. Secret material is held by OpenBao.
type CNPGMigrationNetworkRow struct {
	DecisionID string
	Intent     json.RawMessage
}

// ListNetworkIntents supplies one stable cursor page of live issued leases
// and the Prepare witness saved with each lease's issuance.
func (s *CNPGMigrationLeasePostgres) ListNetworkIntents(ctx context.Context, after string,
	limit int,
) ([]CNPGMigrationNetworkRow, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if limit < 1 || limit > CNPGMigrationReconcileLimit || (after != "" && !jwsv1.ValidJTI(after)) {
		return nil, dborderowner.ErrDenied
	}
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	result := make([]CNPGMigrationNetworkRow, 0, limit)
	err := store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := checkMigrationJournal(ctx, tx, "iori_job_migration"); err != nil {
			return false, err
		}
		rows, err := tx.Query(ctx,
			`SELECT page.decision_id::text,page.intent FROM iori_job_migration.network_intents($1::text::uuid,$2) page ORDER BY page.decision_id`, after, limit)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		previous := after
		for rows.Next() {
			var row CNPGMigrationNetworkRow
			if err := rows.Scan(&row.DecisionID, &row.Intent); err != nil {
				return false, err
			}
			if len(result) == limit || !jwsv1.ValidJTI(row.DecisionID) || row.DecisionID <= previous ||
				len(row.Intent) >= 16384 || !json.Valid(row.Intent) {
				return false, dborderowner.ErrUnavailable
			}
			result = append(result, row)
			previous = row.DecisionID
		}
		return true, rows.Err()
	})
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return result, nil
}
