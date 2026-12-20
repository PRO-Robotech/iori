// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadplans persists the independent owner's approved workload plans.
package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/PRO-Robotech/corelib/dbready"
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

// OpenPostgresStore verifies each runtime connection to the plan owner's
// primary. The deployment installs the schema and grants before startup.
func OpenPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*PostgresStore, error) {
	return openPostgresStore(ctx, config, authority, 0)
}

// OpenPostgresStoreWithRetry waits for transient database startup failures.
// The caller supplies the startup deadline and a timeout for each attempt.
func OpenPostgresStoreWithRetry(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority,
	attemptTimeout time.Duration,
) (*PostgresStore, error) {
	if _, bounded := ctx.Deadline(); !bounded || attemptTimeout <= 0 {
		return nil, errPlanStore
	}
	return openPostgresStore(ctx, config, authority, attemptTimeout)
}

func openPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority, attemptTimeout time.Duration) (*PostgresStore, error) {
	if config == nil || authority == nil {
		return nil, errPlanStore
	}
	pool, err := openPlanPoolWithRetry(ctx, config, checkStoreAdmission, attemptTimeout)
	if err != nil {
		return nil, err
	}
	return &PostgresStore{pool: pool, authority: authority}, nil
}

func openPlanPool(ctx context.Context, config *pgxpool.Config, admit func(context.Context, *pgx.Conn) error) (*pgxpool.Pool, error) {
	return openPlanPoolWithRetry(ctx, config, admit, 0)
}

func openPlanPoolWithRetry(ctx context.Context, config *pgxpool.Config, admit func(context.Context, *pgx.Conn) error,
	attemptTimeout time.Duration,
) (*pgxpool.Pool, error) {
	config = config.Copy()
	if attemptTimeout > 0 && (config.ConnConfig.ConnectTimeout <= 0 || config.ConnConfig.ConnectTimeout > attemptTimeout) {
		// Pool connection creation can outlive a canceled Ping.
		config.ConnConfig.ConnectTimeout = attemptTimeout
	}
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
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
	if err := pingPlanPool(ctx, pool.Ping, attemptTimeout); err != nil {
		pool.Close()
		return nil, errPlanStore
	}
	return pool, nil
}

func pingPlanPool(ctx context.Context, ping func(context.Context) error, attemptTimeout time.Duration) error {
	if attemptTimeout == 0 {
		return ping(ctx)
	}
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := ping(attempt)
		cancel()
		if err == nil {
			return ctx.Err()
		}
		if !retryablePlanConnection(err) {
			return err
		}
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func retryablePlanConnection(err error) bool {
	var serverErr *pgconn.PgError
	if errors.As(err, &serverErr) {
		// Only server failures use the shared startup policy. The plan
		// reader also retries SQL connection loss and handles DNS separately.
		return dbready.IsNotReady(serverErr) || serverErr.Code == "08001" || serverErr.Code == "08006"
	}
	// CNPG can create its writer Service after the controller starts.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return true
	}
	var networkErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err) ||
		(errors.As(err, &networkErr) && networkErr.Timeout()) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, io.EOF)
}

func (s *PostgresStore) Close() { s.pool.Close() }

func checkStoreAdmission(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT current_user = session_user AND login.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, 'iori_workload_plan_runtime', 'USAGE')
		AND plans.relkind = 'r' AND plans.relpersistence = 'p' AND NOT plans.relrowsecurity
		AND receipts.relkind = 'r' AND receipts.relpersistence = 'p' AND NOT receipts.relrowsecurity
		AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
				OR role.oid IN (schema.nspowner, plans.relowner, receipts.relowner)
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, plans.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
				OR pg_catalog.has_any_column_privilege(role.oid, plans.oid, 'UPDATE')
				OR pg_catalog.has_column_privilege(role.oid, plans.oid, 'approved_at', 'INSERT')
				OR pg_catalog.has_table_privilege(role.oid, receipts.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, receipts.oid, 'UPDATE, REFERENCES'))
		)
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_table_privilege(session_user, plans.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(session_user, receipts.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(session_user, receipts.oid, 'INSERT')
		AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.unnest(ARRAY['installation_id', 'account_id', 'project_id',
				'application_id', 'environment_id', 'assignment_generation', 'spec_revision',
				'protected_targets_digest', 'target_id', 'component_id', 'profile_id', 'data']) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(session_user, plans.oid, input.column_name, 'INSERT')
		)
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_class AS plans
	JOIN pg_catalog.pg_namespace AS schema ON schema.oid = plans.relnamespace
	JOIN pg_catalog.pg_class AS receipts ON receipts.relnamespace = schema.oid
	WHERE login.rolname = session_user AND schema.nspname = 'iori_workload_plan'
	AND plans.relname = 'approved_plans' AND receipts.relname = 'deployment_pod_admissions'`
	var allowed bool
	if err := conn.QueryRow(ctx, query).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return errPlanStore
	}
	return nil
}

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
