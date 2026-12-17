// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	projectionWriterRole = "iori_vault_projection_runtime"
	projectionReaderRole = "iori_vault_projection_reader"
)

// OpenPostgresJournal verifies each connection to the dedicated journal schema.
// The deployment installs the schema and grants before startup.
func OpenPostgresJournal(ctx context.Context, configuration *pgxpool.Config, authority store.WALAuthority) (*PostgresJournal, error) {
	reader, err := openJournal(ctx, configuration, authority, projectionWriterRole)
	if err != nil {
		return nil, err
	}
	return &PostgresJournal{reader}, nil
}

// OpenPostgresReader connects as the independent read-only proof service.
func OpenPostgresReader(ctx context.Context, configuration *pgxpool.Config, authority store.WALAuthority) (*PostgresReader, error) {
	reader, err := openJournal(ctx, configuration, authority, projectionReaderRole)
	if err != nil {
		return nil, err
	}
	return &PostgresReader{reader}, nil
}

// WatchHumanWakeups uses an admitted writer connection only for scheduling.
// It never trusts a notification as evidence about a candidate or policy.
func (j *PostgresJournal) WatchHumanWakeups(ctx context.Context, wakeups chan<- struct{}) error {
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pooled, err := j.pool.Acquire(startup)
	if err != nil {
		return err
	}
	conn := pooled.Hijack()
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		_ = conn.Close(closeCtx)
	}()
	if _, err := conn.Exec(startup, "LISTEN "+store.VaultHumanProjectionWakeupChannel); err != nil {
		return err
	}
	cancel()
	wake := func() {
		select {
		case wakeups <- struct{}{}:
		default:
		}
	}
	// A reconciliation after LISTEN covers commits missed during startup or reconnect.
	wake()
	for ctx.Err() == nil {
		notice, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		if notice.Channel == store.VaultHumanProjectionWakeupChannel && notice.Payload == "" {
			wake()
		}
	}
	return ctx.Err()
}

func openJournal(ctx context.Context, configuration *pgxpool.Config, authority store.WALAuthority, role string) (postgresJournalReader, error) {
	if configuration == nil || authority == nil {
		return postgresJournalReader{}, ErrProjectionUnavailable
	}
	config := configuration.Copy()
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
		return checkJournalAdmission(ctx, conn, role)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return postgresJournalReader{}, ErrProjectionUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return postgresJournalReader{}, ErrProjectionUnavailable
	}
	return postgresJournalReader{pool: pool, authority: authority}, nil
}

func checkJournalAdmission(ctx context.Context, conn *pgx.Conn, role string) error {
	const query = `WITH journal_calls(routine, writes) AS (
		VALUES ('iori_vault_projection.begin_application(text,text,text,text,uuid)'::regprocedure, true),
			('iori_vault_projection.finish_application(text,text,text,text,uuid,bigint,text)'::regprocedure, true),
			('iori_vault_projection.read_applied(text,text,text)'::regprocedure, false),
			('iori_vault_projection.read_head(text,text,text)'::regprocedure, false)
	)
	SELECT current_user = session_user AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE')
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND history.relkind = 'r' AND history.relpersistence = 'p' AND NOT history.relrowsecurity
		AND (SELECT count(*) = 4 FROM journal_calls AS entry
			JOIN pg_catalog.pg_proc AS code ON code.oid = entry.routine
			WHERE code.prosecdef AND code.proowner = schema.nspowner
			AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.has_function_privilege(session_user, code.oid, 'EXECUTE') = ($2 OR NOT entry.writes))
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program',
					'iori_runtime', 'iori_resolver', 'iori_owner', 'iori_vault_route_runtime')
				OR role.rolname = $3
				OR role.oid IN (db.datdba, schema.nspowner, history.relowner)
				OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, history.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, history.oid, 'SELECT, INSERT, UPDATE')
				OR (NOT $2 AND EXISTS (SELECT FROM journal_calls AS entry WHERE entry.writes
					AND pg_catalog.has_function_privilege(role.oid, entry.routine::oid, 'EXECUTE'))))
		)
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_database AS db CROSS JOIN pg_catalog.pg_class AS history
	JOIN pg_catalog.pg_namespace AS schema ON schema.oid = history.relnamespace
	WHERE login.rolname = session_user AND runtime.rolname = $1
		AND db.datname = pg_catalog.current_database() AND history.oid = 'iori_vault_projection.revisions'::regclass`
	writer := role == projectionWriterRole
	otherRole := projectionWriterRole
	if writer {
		otherRole = projectionReaderRole
	}
	var allowed bool
	if err := conn.QueryRow(ctx, query, role, writer, otherRole).Scan(&allowed); err != nil || !allowed {
		return ErrProjectionUnavailable
	}
	return nil
}
