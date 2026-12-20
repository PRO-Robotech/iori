// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadreadback persists the independent workload owner's snapshots.
package workloadreadback

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	ErrSnapshotConflict = errors.New("conflicting workload snapshots")
	ErrSnapshotTooOld   = errors.New("workload snapshot expired")
	errSnapshotStore    = errors.New("workload snapshot store unavailable")
)

// PostgresStore is the workload owner's durable interval history.
type PostgresStore struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

// OpenPostgresStore admits connections to the independent workload owner's
// primary from a restricted login. The deployment installs its schema first.
func OpenPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*PostgresStore, error) {
	if config == nil || authority == nil {
		return nil, errSnapshotStore
	}
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return errSnapshotStore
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
		return checkStoreAdmission(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errSnapshotStore
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errSnapshotStore
	}
	return &PostgresStore{pool: pool, authority: authority}, nil
}

func (s *PostgresStore) Close() { s.pool.Close() }

func checkStoreAdmission(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT current_user = session_user AND login.rolcanlogin
		AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
		AND pg_catalog.pg_has_role(session_user, 'iori_workload_readback_runtime', 'USAGE')
		AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_roles AS extra
			WHERE (extra.rolsuper OR extra.rolbypassrls OR extra.rolcreaterole OR extra.rolcreatedb OR extra.rolreplication
				OR extra.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program'))
				AND pg_catalog.pg_has_role(session_user, extra.oid, 'MEMBER')
		)
		AND pg_catalog.has_table_privilege(session_user, 'iori_workload_readback.snapshots', 'SELECT')
		AND pg_catalog.has_table_privilege(session_user, 'iori_workload_readback.snapshots', 'INSERT')
		AND NOT pg_catalog.has_table_privilege(session_user, 'iori_workload_readback.snapshots', 'UPDATE, DELETE, TRUNCATE, TRIGGER')
		AND NOT pg_catalog.has_any_column_privilege(session_user, 'iori_workload_readback.snapshots', 'UPDATE')
		AND NOT pg_catalog.has_table_privilege(session_user, 'iori_workload_readback.retention', 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
		AND NOT pg_catalog.has_any_column_privilege(session_user, 'iori_workload_readback.retention', 'INSERT, UPDATE')
		AND NOT pg_catalog.has_schema_privilege(session_user, 'iori_workload_readback', 'CREATE')
		AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_namespace AS schema
			WHERE schema.nspname = 'iori_workload_readback' AND pg_catalog.pg_has_role(session_user, schema.nspowner, 'MEMBER')
		)
		AND NOT pg_catalog.has_function_privilege(session_user, 'iori_workload_readback.prune_expired_snapshots(integer)', 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
		AND policy.minimum_ns >= $1
	FROM pg_catalog.pg_roles AS login CROSS JOIN iori_workload_readback.retention AS policy
	WHERE login.rolname = session_user AND policy.version = 1`
	var allowed bool
	if err := conn.QueryRow(ctx, query, effectreadback.MinWorkloadSnapshotRetention.Nanoseconds()).Scan(&allowed); err != nil || !allowed {
		return errSnapshotStore
	}
	return nil
}

const scopePredicate = `installation_id = $1 AND account_id = $2 AND project_id = $3 AND application_id = $4
	AND environment_id = $5 AND assignment_generation = $6 AND spec_revision = $7 AND protected_targets_digest = $8`

const selectionPredicate = ` AND target_id = $9 AND component_id = $10 AND instance_key = $11 AND instance_ids = $12`

func selectionArgs(selection effectreadback.WorkloadSelection) []any {
	address := selection.Scope.Address
	// The validated UID alphabet excludes commas. The exact array comparison
	// still rejects a different set in the event of a digest collision.
	key := sha256.Sum256([]byte(strings.Join(selection.InstanceIDs, ",")))
	return []any{selection.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID,
		address.EnvironmentID, selection.Scope.AssignmentGeneration, selection.Scope.SpecRevision,
		selection.Scope.ProtectedTargetsDigest, selection.TargetID, selection.ComponentID, key[:], selection.InstanceIDs}
}

// PutWorkloadSnapshot commits an immutable record before returning. A retry of
// the same record succeeds, while a new meaning for its scoped ID conflicts.
func (s *PostgresStore) PutWorkloadSnapshot(ctx context.Context, input effectreadback.WorkloadSnapshot) error {
	snapshot, err := effectreadback.CanonicalWorkloadSnapshot(input)
	if err != nil {
		return err
	}
	err = store.WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		return true, putSnapshot(ctx, tx, snapshot)
	})
	if err != nil && !errors.Is(err, ErrSnapshotTooOld) && !errors.Is(err, ErrSnapshotConflict) {
		return errSnapshotStore
	}
	return err
}

func putSnapshot(ctx context.Context, tx pgx.Tx, snapshot effectreadback.WorkloadSnapshot) error {
	args := append(selectionArgs(snapshot.WorkloadSelection), snapshot.SnapshotID, unixNanoseconds(snapshot.MeasuredAt),
		unixNanoseconds(snapshot.ValidFrom), unixNanoseconds(snapshot.ValidThrough), snapshot.Data)
	const insert = `INSERT INTO iori_workload_readback.snapshots (
		installation_id, account_id, project_id, application_id, environment_id, assignment_generation, spec_revision,
		protected_targets_digest, target_id, component_id, instance_key, instance_ids, snapshot_id,
		measured_at_ns, valid_from_ns, valid_through_ns, data)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
			$14::text::numeric, $15::text::numeric, $16::text::numeric, $17)
		ON CONFLICT (installation_id, account_id, project_id, application_id, environment_id,
			assignment_generation, spec_revision, protected_targets_digest, snapshot_id) DO NOTHING`
	tag, err := tx.Exec(ctx, insert, args...)
	if err != nil {
		if fault := pgfault.Classify(err); fault.Is(pgfault.Check) && fault.Constraint == "workload_snapshot_retained" {
			return ErrSnapshotTooOld
		}
		return errSnapshotStore
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	// A second statement sees a concurrent insertion that the unique index
	// waited for during INSERT, even when the INSERT's own view predates it.
	const replay = `SELECT EXISTS(SELECT 1 FROM iori_workload_readback.snapshots
		WHERE ` + scopePredicate + selectionPredicate + ` AND snapshot_id = $13
		AND measured_at_ns = $14::text::numeric AND valid_from_ns = $15::text::numeric
		AND valid_through_ns = $16::text::numeric AND data = $17)`
	var exact bool
	if err := tx.QueryRow(ctx, replay, args...).Scan(&exact); err != nil {
		return errSnapshotStore
	}
	if !exact {
		return ErrSnapshotConflict
	}
	return nil
}

// FindWorkloadSnapshots reads closed intervals from a single SQL snapshot
// with one primary approval and one remote WAL boundary for confirmed
// snapshots and confirmed expiry. Missing and conflicting selections inside
// the retention window remain inconclusive at their original indexes.
func (s *PostgresStore) FindWorkloadSnapshots(ctx context.Context, queries []effectreadback.WorkloadSnapshotQuery, maxDataBytes int) ([]effectreadback.WorkloadSnapshotResult, error) {
	if len(queries) == 0 || maxDataBytes <= 0 {
		return nil, errSnapshotStore
	}
	selections := make([]effectreadback.WorkloadSelection, len(queries))
	for i, query := range queries {
		selection, err := effectreadback.CanonicalWorkloadSelection(query.WorkloadSelection)
		if err != nil || selection.InstallationID != queries[0].InstallationID || selection.Scope != queries[0].Scope ||
			query.ObservedAt.IsZero() || query.ObservedAt.UTC().Year() < 1 || query.ObservedAt.UTC().Year() > 9999 {
			return nil, errSnapshotStore
		}
		selections[i] = selection
	}

	snapshots := make([]effectreadback.WorkloadSnapshotResult, len(selections))
	err := store.WithWAL(ctx, s.pool, s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		dataBytes := 0
		var expired bool
		for i, selection := range selections {
			snapshot, err := findSnapshot(ctx, tx, selection, queries[i].ObservedAt)
			if errors.Is(err, ErrSnapshotTooOld) {
				snapshots[i].Expired = true
				expired = true
				continue
			}
			if err != nil {
				return false, err
			}
			dataBytes += len(snapshot.Data)
			if dataBytes > maxDataBytes {
				return false, effectreadback.ErrWorkloadSnapshotBatchTooLarge
			}
			snapshots[i].WorkloadSnapshot = snapshot
		}
		return expired || dataBytes > 0, nil
	})
	if errors.Is(err, effectreadback.ErrWorkloadSnapshotBatchTooLarge) {
		return nil, err
	}
	if err != nil {
		return nil, errSnapshotStore
	}
	return snapshots, nil
}

func findSnapshot(ctx context.Context, tx pgx.Tx, selection effectreadback.WorkloadSelection, observedAt time.Time) (effectreadback.WorkloadSnapshot, error) {
	const lookup = `WITH matching AS NOT MATERIALIZED (
		SELECT snapshot_id, measured_at_ns, valid_from_ns, valid_through_ns, data
		FROM iori_workload_readback.snapshots
		WHERE ` + scopePredicate + selectionPredicate + `
			AND valid_from_ns <= $13::text::numeric AND valid_through_ns >= $13::text::numeric
			AND $13::text::numeric >= iori_workload_readback.available_since_ns()
	), chosen AS (
		SELECT * FROM matching ORDER BY valid_through_ns - valid_from_ns, snapshot_id LIMIT 1
	)
	SELECT snapshot_id, measured_at_ns::text, valid_from_ns::text, valid_through_ns::text, data,
		EXISTS (SELECT 1 FROM matching WHERE matching.data <> chosen.data)
	FROM chosen
	WHERE NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('fsync') = 'on'`
	var measured, from, through string
	var divergent bool
	snapshot := effectreadback.WorkloadSnapshot{WorkloadSelection: selection}
	err := tx.QueryRow(ctx, lookup, append(selectionArgs(selection), unixNanoseconds(observedAt))...).Scan(
		&snapshot.SnapshotID, &measured, &from, &through, &snapshot.Data, &divergent)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// A missing point can still arrive. Only the store can establish
		// that its admission trigger now excludes this exact timestamp.
		// Use the same transaction, retention policy and database clock.
		const outsideRetention = `SELECT $1::text::numeric < iori_workload_readback.available_since_ns()
			WHERE NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('fsync') = 'on'`
		var expired bool
		if err := tx.QueryRow(ctx, outsideRetention, unixNanoseconds(observedAt)).Scan(&expired); err != nil {
			return effectreadback.WorkloadSnapshot{}, errSnapshotStore
		}
		if expired {
			return effectreadback.WorkloadSnapshot{}, ErrSnapshotTooOld
		}
		return effectreadback.WorkloadSnapshot{}, nil
	case err == nil && divergent:
		return effectreadback.WorkloadSnapshot{}, nil
	case err != nil:
		return effectreadback.WorkloadSnapshot{}, errSnapshotStore
	}
	snapshot.MeasuredAt = instantFromNanoseconds(measured)
	snapshot.ValidFrom = instantFromNanoseconds(from)
	snapshot.ValidThrough = instantFromNanoseconds(through)
	canonical, err := effectreadback.CanonicalWorkloadSnapshot(snapshot)
	if err != nil {
		return effectreadback.WorkloadSnapshot{}, errSnapshotStore
	}
	return canonical, nil
}

// UnixNano spans about 584 years. The protocol's UTC calendar accepts years
// 1–9999, so use a PostgreSQL numeric(21,0) epoch count through round-trip.
func unixNanoseconds(instant time.Time) string {
	seconds := big.NewInt(instant.Unix())
	seconds.Mul(seconds, big.NewInt(int64(time.Second)))
	return seconds.Add(seconds, big.NewInt(int64(instant.Nanosecond()))).String()
}

func instantFromNanoseconds(text string) time.Time {
	ns, ok := new(big.Int).SetString(text, 10)
	if !ok {
		return time.Time{}
	}
	seconds, remainder := ns.QuoRem(ns, big.NewInt(int64(time.Second)), new(big.Int))
	return time.Unix(seconds.Int64(), remainder.Int64()).UTC()
}
