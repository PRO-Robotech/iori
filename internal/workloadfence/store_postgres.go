// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// PostgresStore is the external effect owner's durable command journal.
type PostgresStore struct{ *postgresJournal }

// PostgresReader reads WAL-confirmed snapshots from the journal.
type PostgresReader struct{ *postgresJournal }

type postgresJournal struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

// OpenPostgresStore admits runtime sessions to the journal's dedicated primary.
func OpenPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*PostgresStore, error) {
	journal, err := openPostgresJournal(ctx, config, authority, checkJournalAdmission)
	if err != nil {
		return nil, err
	}
	return &PostgresStore{journal}, nil
}

// OpenPostgresReader admits the read-only login to the journal's dedicated primary.
func OpenPostgresReader(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*PostgresReader, error) {
	scoped, err := store.RequireDatabaseContract(authority, store.ContractFenceReader)
	if err != nil {
		return nil, store.WrapPostgresStartupError(ErrUnavailable, "require journal reader WAL contract", err)
	}
	journal, err := openPostgresJournal(ctx, config, scoped, checkJournalReaderAdmission)
	if err != nil {
		return nil, err
	}
	return &PostgresReader{journal}, nil
}

func openPostgresJournal(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority,
	admit func(context.Context, *pgx.Conn) error) (*postgresJournal, error) {
	if config == nil || authority == nil {
		return nil, ErrUnavailable
	}
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return ErrUnavailable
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
		return nil, store.WrapPostgresStartupError(ErrUnavailable, "configure journal primary", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, store.WrapPostgresStartupError(ErrUnavailable, "connect to journal primary", err)
	}
	return &postgresJournal{pool: pool, authority: authority}, nil
}

func (s *postgresJournal) Close() { s.pool.Close() }

var _ Journal = (*PostgresStore)(nil)

func checkJournalReaderAdmission(ctx context.Context, conn *pgx.Conn) error {
	if err := store.AuthenticateJournalSession(ctx, conn, store.ContractFenceReader); err != nil {
		return ErrUnavailable
	}
	return nil
}

func checkJournalAdmission(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT current_user = session_user AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE')
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
		AND (SELECT count(*) = 2 FROM pg_catalog.pg_class AS relation
			WHERE relation.relnamespace = schema.oid AND relation.relname IN ('heads', 'events')
			AND relation.relkind = 'r' AND relation.relpersistence = 'p' AND NOT relation.relrowsecurity
			AND pg_catalog.has_table_privilege(session_user, relation.oid, 'SELECT')
			AND CASE relation.relname WHEN 'heads' THEN
				pg_catalog.has_table_privilege(session_user, relation.oid, 'INSERT')
				AND pg_catalog.has_column_privilege(session_user, relation.oid, 'sequence', 'UPDATE')
				AND pg_catalog.has_column_privilege(session_user, relation.oid, 'pending', 'UPDATE')
			ELSE NOT EXISTS (
				SELECT 1 FROM pg_catalog.unnest(ARRAY['installation_id', 'account_id', 'project_id',
					'application_id', 'environment_id', 'target_id', 'sequence', 'pending', 'fence',
					'command_id', 'command_state', 'command']) AS required(column_name)
				WHERE NOT pg_catalog.has_column_privilege(session_user, relation.oid, required.column_name, 'INSERT')
			) END)
		AND NOT EXISTS (
			SELECT 1 FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
					OR role.oid = database.datdba OR pg_catalog.has_database_privilege(role.oid, database.oid, 'CREATE')
				OR role.oid = schema.nspowner OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
					OR EXISTS (
						SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
						AND (role.oid = code.proowner OR pg_catalog.has_function_privilege(role.oid, code.oid, 'EXECUTE'))
					)
				OR EXISTS (
					SELECT 1 FROM pg_catalog.pg_class AS relation
					WHERE relation.relnamespace = schema.oid AND relation.relname IN ('heads', 'events')
					AND (role.oid = relation.relowner
							OR pg_catalog.has_table_privilege(role.oid, relation.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
						OR EXISTS (
							SELECT 1 FROM pg_catalog.pg_attribute AS attr
							WHERE attr.attrelid = relation.oid AND attr.attnum > 0 AND NOT attr.attisdropped
							AND ((relation.relname = 'events' OR attr.attname NOT IN ('sequence', 'pending'))
								AND pg_catalog.has_column_privilege(role.oid, relation.oid, attr.attnum, 'UPDATE')
								OR relation.relname = 'events' AND attr.attname = 'recorded_at'
								AND pg_catalog.has_column_privilege(role.oid, relation.oid, attr.attnum, 'INSERT'))
						)
					)
				)
			)
		)
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_namespace AS schema CROSS JOIN pg_catalog.pg_database AS database
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_workload_fence_runtime'
	AND schema.nspname = 'iori_workload_fence' AND database.datname = pg_catalog.current_database()`
	var allowed bool
	if err := conn.QueryRow(ctx, query).Scan(&allowed); err != nil {
		return fmt.Errorf("%w: check journal runtime privileges: %w", ErrUnavailable, err)
	}
	if !allowed {
		return ErrUnavailable
	}
	if err := store.CheckFenceJournalLayout(ctx, conn); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}
