// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// NewMetadataReader configures a product reader without opening a PostgreSQL
// connection. Each read authorizes its session in the WAL-bound transaction.
func NewMetadataReader(ctx context.Context, configuration *pgxpool.Config, cfg Config, wal store.WALAuthority) (*MetadataReader, error) {
	if !cfg.validEnrollment() || configuration == nil || configuration.ConnConfig == nil {
		return nil, ErrInvalid
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	cfg.VerifyAdmission, cfg.VerifyResources, cfg.VerifyPublication = nil, nil, nil
	registry, err := newRegistry(ctx, configuration, cfg, wal, nil, true)
	if err != nil {
		return nil, err
	}
	registry.authorizeRead = func(ctx context.Context, tx pgx.Tx) error {
		return authorizeMetadataRead(ctx, tx, cfg.Scope)
	}
	return &MetadataReader{store: registry}, nil
}

func authorizeMetadataRead(ctx context.Context, tx pgx.Tx, scope Scope) error {
	const query = `SELECT iori_db_order.authorize_metadata_read($1,$2,$3,$4,$5)`
	var allowed bool
	if err := tx.QueryRow(ctx, query, scopeArgs(scope)...).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}
