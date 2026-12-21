// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckSchema verifies the binary's required migration prefix before startup.
// Compatible newer migrations remain available to other serving versions.
func (s *Store) CheckSchema(ctx context.Context) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error { return checkRequiredSchema(ctx, tx) })
}

// WALReadiness only reads the WAL controller's published observation. It
// cannot authorize a transaction or trigger a fresh infrastructure probe.
type WALReadiness interface {
	ReadWALReadiness(context.Context, WALBoundary) (primary, durability error)
}

// CheckReadiness observes the API's own login, schema and primary in one
// read-only snapshot. The WAL controller supplies the readiness of that
// primary and the remote flush status for the sampled boundary.
func (s *Store) CheckReadiness(ctx context.Context) (database, durability error) {
	var session databaseSession
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			if err := checkRuntime(ctx, tx); err != nil {
				return err
			}
			if err := checkRequiredSchema(ctx, tx); err != nil {
				return err
			}
			sample, err := sampleSession(ctx, tx, false)
			session = sample
			return err
		})
	if err != nil {
		return fmt.Errorf("check database readiness: %w", err), nil
	}
	return publishedWALReadiness(ctx, s.authority, session.WALBoundary)
}

// CheckWALReadiness samples the directory's own connection without opening a
// synthetic protected transaction. It never returns a reusable approval.
func CheckWALReadiness(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority) (database, durability error) {
	if ctx == nil || pool == nil || ctx.Err() != nil {
		return ErrWALSampleIneligible, nil
	}
	session, err := sampleSession(ctx, pool, false)
	if err != nil {
		return err, nil
	}
	return publishedWALReadiness(ctx, authority, session.WALBoundary)
}

func publishedWALReadiness(ctx context.Context, authority WALAuthority, boundary WALBoundary) (database, durability error) {
	reader, ok := authority.(WALReadiness)
	if !ok || ctx.Err() != nil {
		return ErrWALAuthorityUnavailable, nil
	}
	primary, flush := reader.ReadWALReadiness(WithReadinessProbe(ctx), boundary)
	if primary != nil {
		return walAuthorityFailure("read admitted primary", primary), nil
	}
	if flush != nil {
		return nil, walAuthorityFailure("read standby flush", flush)
	}
	return nil, ctx.Err()
}

func checkRequiredSchema(ctx context.Context, tx pgx.Tx) error {
	latest := migrations[len(migrations)-1].version
	applied, err := appliedMigrations(ctx, tx, &latest)
	if err != nil {
		return err
	}
	if applied != len(migrations) {
		return errors.New("Iori PostgreSQL schema is incomplete")
	}
	return nil
}
