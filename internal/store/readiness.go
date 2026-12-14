// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// CheckSchema verifies the binary's required migration prefix before startup.
// Compatible newer migrations remain available to other serving versions.
func (s *Store) CheckSchema(ctx context.Context) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error { return checkRequiredSchema(ctx, tx) })
}

// CheckReadiness checks the login, schema and primary in one read-only
// snapshot, then verifies remote flush for the sampled WAL boundary. The
// second result is meaningful after the database and primary are verified.
// The probe writes nothing and grants no future attempt.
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
	ctx = WithReadinessProbe(ctx)
	approval, err := openWAL(ctx, s.authority, session.Primary)
	if err != nil {
		return err, nil
	}
	if err := ctx.Err(); err != nil {
		return err, nil
	}
	if err := s.authority.Confirm(ctx, approval, session.WALBoundary); err != nil {
		return nil, walAuthorityFailure("confirm readiness boundary", err)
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
