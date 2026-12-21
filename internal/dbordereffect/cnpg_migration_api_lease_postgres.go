// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NewCNPGMigrationAPILeaseReader uses the API's existing pool. Its only access
// to the migration journal is one complete request read back through WAL.
func NewCNPGMigrationAPILeaseReader(ctx context.Context, pool *pgxpool.Pool, authority store.WALAuthority) (ReadCNPGMigrationLease, error) {
	if ctx == nil || ctx.Err() != nil || pool == nil || authority == nil || pool.Config().ConnConfig.User != "iori_api" {
		return nil, dborderowner.ErrUnavailable
	}
	return func(ctx context.Context, request CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
		return readCNPGMigrationLease(ctx, pool, authority, request,
			`SELECT lease_version, lease_phase, lease_oid FROM iori_job_migration_api.read_lease(iori_job_migration_access.lease($1))`, nil)
	}, nil
}
