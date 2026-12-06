// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

var errAttemptStore = errors.New("Vault operation attempt ledger unavailable")

// AttemptStore is the protected Vault route's shared ledger. Store success is a
// precondition for forwarding the operation. All replicas use the same ledger
// for an installation, so replacing a route, profile or signing key cannot
// make an already consumed attempt available.
type AttemptStore struct {
	pool         *pgxpool.Pool
	wal          store.WALAuthority
	installation string
}

// OpenAttemptStore connects to the ledger's approved primary with the
// restricted runtime role. The operator installs the ledger separately.
func OpenAttemptStore(ctx context.Context, configuration *pgxpool.Config, wal store.WALAuthority, installation string) (*AttemptStore, error) {
	if configuration == nil || wal == nil || !jwsv1.ValidID(installation) {
		return nil, errAttemptStore
	}
	config := configuration.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return errAttemptStore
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
		return checkAttemptStoreAdmission(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errAttemptStore
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errAttemptStore
	}
	return &AttemptStore{pool: pool, wal: wal, installation: installation}, nil
}

func (s *AttemptStore) Close() { s.pool.Close() }

func checkAttemptStoreAdmission(ctx context.Context, conn *pgx.Conn) error {
	const admission = `WITH ledger_relations AS (
		SELECT * FROM pg_catalog.pg_class AS relation
		WHERE relation.oid IN ('iori_vault_route.attempts'::regclass, 'iori_vault_route.retention'::regclass)
	), ledger_functions AS (
		SELECT * FROM pg_catalog.pg_proc AS code
		WHERE code.oid IN ('iori_vault_route.consume_attempt(text,uuid,timestamptz)'::regprocedure,
			'iori_vault_route.prune_attempts(integer)'::regprocedure)
	)
	SELECT current_user = session_user AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE')
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'iori_vault_route.consume_attempt(text,uuid,timestamptz)', 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND (SELECT count(*) = 2 FROM ledger_relations
			WHERE relkind = 'r' AND relpersistence = 'p' AND NOT relrowsecurity)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
				OR role.oid = db.datdba OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR role.oid = schema.nspowner OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR EXISTS (SELECT FROM ledger_functions WHERE proowner = role.oid)
				OR pg_catalog.has_function_privilege(role.oid, 'iori_vault_route.prune_attempts(integer)', 'EXECUTE')
				OR EXISTS (
					SELECT FROM ledger_relations AS relation
					WHERE relation.relowner = role.oid
					OR pg_catalog.has_table_privilege(role.oid, relation.oid,
						'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
					OR pg_catalog.has_any_column_privilege(role.oid, relation.oid, 'SELECT, INSERT, UPDATE')
				)
			)
		)
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_namespace AS schema CROSS JOIN pg_catalog.pg_database AS db
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_vault_route_runtime'
		AND schema.nspname = 'iori_vault_route' AND db.datname = pg_catalog.current_database()`
	var admitted bool
	if err := conn.QueryRow(ctx, admission).Scan(&admitted); err != nil || !admitted {
		return errAttemptStore
	}
	return nil
}

// Consume accepts exactly one use of a verified attempt while its deadline is
// live. A caller must require true and nil error before dispatch. A lost or
// unconfirmed commit never authorizes dispatch.
func (s *AttemptStore) Consume(ctx context.Context, attemptID string, expiresAt time.Time) (bool, error) {
	now := time.Now()
	if !jwsv1.ValidJTI(attemptID) || !expiresAt.After(now) || expiresAt.After(now.Add(maxWindow)) || ctx.Err() != nil {
		return false, nil
	}
	ctx, stop := context.WithDeadline(ctx, expiresAt)
	defer stop()
	var consumed bool
	err := store.WithWAL(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, `SELECT iori_vault_route.consume_attempt($1, $2::text::uuid, $3)`,
			s.installation, attemptID, expiresAt.UTC()).Scan(&consumed)
		return consumed, err
	})
	if err != nil {
		return false, errAttemptStore
	}
	return consumed && ctx.Err() == nil && time.Now().Before(expiresAt), nil
}
