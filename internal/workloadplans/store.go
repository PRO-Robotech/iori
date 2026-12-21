// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadplans persists the independent owner's approved workload plans.
package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
)

var errPlanStore = errors.New("approved workload plan store unavailable")

type PostgresStore struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

var _ effectreadback.ApprovedWorkloadPlanStore = (*PostgresStore)(nil)

// OpenPostgresStore creates a lazy handle. The WAL controller's publication
// for the serving database and login is required by every plan transaction.
func OpenPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*PostgresStore, error) {
	if config == nil || config.ConnConfig == nil || config.ConnConfig.User != store.ContractWorkloadPlan.Login() {
		return nil, errPlanStore
	}
	scoped, err := store.RequireDatabaseContract(authority, store.ContractWorkloadPlan)
	if err != nil {
		return nil, errPlanStore
	}
	pool, err := openWorkloadPlanPool(ctx, config)
	if err != nil {
		return nil, err
	}
	return &PostgresStore{pool: pool, authority: scoped}, nil
}

func planPoolConfig(config *pgxpool.Config) *pgxpool.Config {
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	return config
}

func openWorkloadPlanPool(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error) {
	config = planPoolConfig(config)
	config.MinConns, config.MinIdleConns = 0, 0
	// The WAL statement identifies and authenticates the actual transaction
	// on its serving backend, including when the connection is reused.
	config.ConnConfig.ValidateConnect = nil
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errPlanStore
	}
	return pool, nil
}

func openPlanPool(ctx context.Context, config *pgxpool.Config, admit func(context.Context, *pgx.Conn) error) (*pgxpool.Pool, error) {
	config = planPoolConfig(config)
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return err
		}
		if validateConnect != nil {
			return validateConnect(ctx, conn)
		}
		return nil
	}
	afterConnect := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if afterConnect != nil {
			if err := afterConnect(ctx, conn); err != nil {
				return err
			}
		}
		return admit(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errPlanStore
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errPlanStore
	}
	return pool, nil
}

func (s *PostgresStore) Close() { s.pool.Close() }

const planKey = `installation_id, account_id, project_id, application_id, environment_id,
	assignment_generation, spec_revision, protected_targets_digest, target_id, component_id`

const planPredicate = `installation_id = $1 AND account_id = $2 AND project_id = $3 AND application_id = $4
	AND environment_id = $5 AND assignment_generation = $6 AND spec_revision = $7 AND protected_targets_digest = $8
	AND target_id = $9 AND component_id = $10`

func selectionArgs(selection effectreadback.WorkloadProfileQuery) []any {
	address := selection.Scope.Address
	return []any{selection.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID,
		address.EnvironmentID, selection.Scope.AssignmentGeneration, selection.Scope.SpecRevision,
		selection.Scope.ProtectedTargetsDigest, selection.Target.TargetID, selection.ComponentID}
}

// PutApprovedWorkloadPlan inserts one profile per protected component and
// confirms its committed WAL. Exact retries return the original approval time.
func (s *PostgresStore) PutApprovedWorkloadPlan(ctx context.Context, record effectreadback.ApprovedWorkloadPlan) (effectreadback.ApprovedWorkloadPlan, error) {
	canonical, err := effectreadback.CanonicalApprovedWorkloadPlan(record)
	if err != nil {
		return effectreadback.ApprovedWorkloadPlan{}, err
	}
	record.Data = canonical
	var conflict bool
	err = store.WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const insert = `INSERT INTO iori_workload_plan.approved_plans (` + planKey + `, profile_id, data)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT (` + planKey + `) DO NOTHING RETURNING approved_at, pg_catalog.clock_timestamp()`
		args := append(selectionArgs(record.Selection), record.Selection.ProfileID, []byte(record.Data))
		var approved, read time.Time
		err := tx.QueryRow(ctx, insert, args...).Scan(&approved, &read)
		if !errors.Is(err, pgx.ErrNoRows) {
			record.ApprovedAt, record.ReadAt = approved.UTC(), read.UTC()
			return true, err
		}
		// READ COMMITTED takes a new snapshot after the unique index has
		// resolved a concurrent insert. That makes the winning row visible.
		selection := record.Selection
		selection.ProfileID = ""
		stored, err := findPlan(ctx, tx, selection)
		if err != nil || stored == nil {
			return false, errPlanStore
		}
		conflict = record.Selection != stored.Selection || !bytes.Equal(record.Data, stored.Data)
		record = *stored
		return true, nil
	})
	if err != nil || !validApprovalTime(record.ApprovedAt) || !validApprovalTime(record.ReadAt) || record.ReadAt.Before(record.ApprovedAt) {
		return effectreadback.ApprovedWorkloadPlan{}, errPlanStore
	}
	if conflict {
		return effectreadback.ApprovedWorkloadPlan{}, effectreadback.ErrWorkloadPlanConflict
	}
	return record, nil
}

// FindApprovedWorkloadPlan returns a record, or a confirmed absence, from a
// single approved primary snapshot. An omitted profile ID selects the only
// approval for the protected component.
func (s *PostgresStore) FindApprovedWorkloadPlan(ctx context.Context, selection effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	return readApprovedWorkloadPlan(ctx, s.pool, s.authority, selection)
}

func readApprovedWorkloadPlan(ctx context.Context, pool *pgxpool.Pool, authority store.WALAuthority,
	selection effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	if err := effectreadback.ValidateWorkloadPlanSelection(selection); err != nil {
		return nil, err
	}
	var result *effectreadback.ApprovedWorkloadPlan
	err := store.WithWAL(ctx, pool, authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		result, err = findPlan(ctx, tx, selection)
		return true, err
	})
	if err != nil {
		return nil, errPlanStore
	}
	return result, nil
}

func findPlan(ctx context.Context, tx pgx.Tx, selection effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	const lookup = `SELECT profile_id, data, approved_at, pg_catalog.clock_timestamp() FROM iori_workload_plan.approved_plans
		WHERE ` + planPredicate + ` AND ($11 = '' OR profile_id = $11)`
	record := effectreadback.ApprovedWorkloadPlan{Selection: selection}
	err := tx.QueryRow(ctx, lookup, append(selectionArgs(selection), selection.ProfileID)...).Scan(
		&record.Selection.ProfileID, &record.Data, &record.ApprovedAt, &record.ReadAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !validApprovalTime(record.ApprovedAt) || !validApprovalTime(record.ReadAt) || record.ReadAt.Before(record.ApprovedAt) {
		return nil, errPlanStore
	}
	canonical, err := effectreadback.CanonicalStoredWorkloadPlan(record)
	if err != nil || !bytes.Equal(canonical, record.Data) {
		return nil, errPlanStore
	}
	record.ApprovedAt = record.ApprovedAt.UTC()
	record.ReadAt = record.ReadAt.UTC()
	return &record, nil
}

func validApprovalTime(approved time.Time) bool {
	year := approved.UTC().Year()
	return !approved.IsZero() && year >= 1 && year <= 9999
}
