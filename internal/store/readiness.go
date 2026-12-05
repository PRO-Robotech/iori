// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// CheckSchema verifies the binary's required migration prefix before startup.
// Compatible newer migrations remain available to other serving versions.
func (s *Store) CheckSchema(ctx context.Context) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error { return checkRequiredSchema(ctx, tx) })
}

// CheckDatabase verifies the restricted login, serving database and installed
// schema from one read-only snapshot. It never applies migrations.
func (s *Store) CheckDatabase(ctx context.Context) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("begin database readiness check: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err := checkRuntime(ctx, tx); err != nil {
		return err
	}
	session, err := sampleSession(ctx, tx)
	if err != nil {
		return err
	}
	if err := checkRequiredSchema(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("finish database readiness check: %w", err)
	}
	_, err = openWAL(WithReadinessProbe(ctx), s.authority, session.Primary)
	if err != nil {
		return err
	}
	return ctx.Err()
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

// CheckMutationDurability reports whether a new sampled WAL boundary can be
// confirmed. Like the per-attempt admission, this needs an independent WAL
// authority. This probe creates no durable writes and grants no future attempt.
func (s *Store) CheckMutationDurability(ctx context.Context) error {
	session, err := sampleSession(ctx, s.pool)
	if err != nil {
		return err
	}
	ctx = WithReadinessProbe(ctx)
	approval, err := openWAL(ctx, s.authority, session.Primary)
	if err != nil {
		return err
	}
	if err := s.authority.Confirm(ctx, approval, session.WALBoundary); err != nil {
		return walAuthorityFailure("confirm readiness boundary", err)
	}
	return ctx.Err()
}
