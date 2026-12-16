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
	journal, err := openPostgresJournal(ctx, config, authority, checkJournalReaderAdmission)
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
	const query = `SELECT current_user = session_user AND login.rolcanlogin
		AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS other
			WHERE other.oid <> login.oid AND pg_catalog.pg_has_role(session_user, other.oid, 'MEMBER'))
		AND login.oid <> database.datdba AND NOT pg_catalog.has_database_privilege(session_user, database.oid, 'CREATE')
		AND login.oid <> schema.nspowner AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'CREATE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
		AND (SELECT count(*) = 2 FROM pg_catalog.pg_class AS relation
			WHERE relation.relnamespace = schema.oid AND relation.relname IN ('heads', 'events')
			AND relation.relkind = 'r' AND relation.relpersistence = 'p' AND NOT relation.relrowsecurity
			AND relation.relowner <> login.oid
			AND pg_catalog.has_table_privilege(session_user, relation.oid, 'SELECT')
			AND NOT pg_catalog.has_table_privilege(session_user, relation.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
			AND NOT pg_catalog.has_any_column_privilege(session_user, relation.oid, 'INSERT, UPDATE, REFERENCES'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
			AND (login.oid = code.proowner OR pg_catalog.has_function_privilege(session_user, code.oid, 'EXECUTE')))
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_namespace AS schema
	CROSS JOIN pg_catalog.pg_database AS database
	WHERE login.rolname = session_user AND login.rolname = 'iori_workload_fence_reader'
	AND schema.nspname = 'iori_workload_fence' AND database.datname = pg_catalog.current_database()`
	var allowed bool
	if err := conn.QueryRow(ctx, query).Scan(&allowed); err != nil {
		return fmt.Errorf("%w: check journal reader privileges: %w", ErrUnavailable, err)
	}
	if !allowed {
		return ErrUnavailable
	}
	return checkJournalLayout(ctx, conn)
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
	return checkJournalLayout(ctx, conn)
}

// checkJournalLayout checks the installed catalog objects the runtime relies
// on, including each index's key and predicate and each trigger's timing and body.
func checkJournalLayout(ctx context.Context, conn *pgx.Conn) error {
	// Hash the exact prosrc from the installed workload fence contract.
	const durableWriteHash = "8439adf8860a00657675c67135d6f273034e08677e5f5a4da0a4b0debd80ec6d"
	const nextHeadHash = "92e85e5268d6231696970bda64f11f66534e4195b458f56e90cc8a35a3bb5c97"
	// Trigger type bits from pg_trigger encode ROW=1, BEFORE=2, INSERT=4,
	// and UPDATE=16. The evidence trigger is an AFTER trigger.
	const query = `WITH relations AS (
		SELECT c.oid, c.relname FROM pg_catalog.pg_class AS c
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = 'iori_workload_fence' AND c.relname IN ('heads', 'events')
	), expected_indexes(relation, keys, predicate, expression) AS (VALUES
		('heads', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id'], NULL::text, NULL::text),
		('heads', ARRAY['cluster_id','namespace_uid','object_name'], NULL, NULL),
		('heads', ARRAY['installation_id','account_id','project_id','application_id','environment_id','owner_id'], 'pending', NULL),
		('events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','sequence'], NULL, NULL),
		('events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','sequence','pending'], NULL, NULL),
		('events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','command_id',''],
			'command_id IS NOT NULL', 'command_state = ''reserved''::text')
	), journal_indexes AS (
		SELECT r.relname, ARRAY(
			SELECT coalesce(a.attname::text, '') FROM pg_catalog.unnest(i.indkey::smallint[]) WITH ORDINALITY AS key(attnum, position)
			LEFT JOIN pg_catalog.pg_attribute AS a ON a.attrelid = r.oid AND a.attnum = key.attnum ORDER BY key.position
		) AS keys,
		pg_catalog.btrim(pg_catalog.pg_get_expr(i.indpred, r.oid), '()') AS predicate,
		pg_catalog.btrim(pg_catalog.pg_get_expr(i.indexprs, r.oid), '()') AS expression
		FROM relations AS r JOIN pg_catalog.pg_index AS i ON i.indrelid = r.oid
		WHERE i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
		AND i.indnatts = i.indnkeyatts
	), expected_links(source, destination, keys, deferred) AS (VALUES
		('heads', 'events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','sequence','pending'], true),
		('events', 'heads', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id'], false)
	), foreign_links AS (
		SELECT src.relname AS source, dst.relname AS destination, c.condeferrable AS deferred,
		ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS key(attnum, position)
			JOIN pg_catalog.pg_attribute AS a ON a.attrelid = src.oid AND a.attnum = key.attnum ORDER BY key.position) AS source_keys,
		ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.confkey) WITH ORDINALITY AS key(attnum, position)
			JOIN pg_catalog.pg_attribute AS a ON a.attrelid = dst.oid AND a.attnum = key.attnum ORDER BY key.position) AS destination_keys
		FROM pg_catalog.pg_constraint AS c JOIN relations AS src ON src.oid = c.conrelid
		JOIN relations AS dst ON dst.oid = c.confrelid
		WHERE c.contype = 'f' AND c.convalidated AND c.conenforced AND c.condeferrable = c.condeferred
		AND c.confupdtype = 'a' AND c.confdeltype = 'a' AND c.confmatchtype = 's'
		AND (SELECT count(*) = 4 FROM pg_catalog.pg_trigger AS t
			WHERE t.tgconstraint = c.oid AND t.tgisinternal AND t.tgenabled IN ('O', 'A'))
	), expected_triggers(relation, name, timing, deferred, body_hash) AS (VALUES
		('heads', 'require_durable_write', 23, false, $1::text),
		('heads', 'require_next_head', 21, true, $2::text),
		('events', 'require_durable_write', 7, false, $1::text)
	)
	SELECT NOT EXISTS (
		SELECT FROM expected_indexes AS want WHERE NOT EXISTS (
			SELECT FROM journal_indexes AS actual WHERE actual.relname = want.relation AND actual.keys = want.keys
			AND actual.predicate IS NOT DISTINCT FROM want.predicate AND actual.expression IS NOT DISTINCT FROM want.expression
		)
	), NOT EXISTS (
		SELECT FROM expected_links AS want WHERE NOT EXISTS (
			SELECT FROM foreign_links AS actual WHERE actual.source = want.source AND actual.destination = want.destination
			AND actual.source_keys = want.keys AND actual.destination_keys = want.keys AND actual.deferred = want.deferred
		)
	), NOT EXISTS (
		SELECT FROM expected_triggers AS want WHERE NOT EXISTS (
			SELECT FROM relations AS r JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = r.oid
			JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid
			JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
			JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
			WHERE r.relname = want.relation AND t.tgname = want.name AND t.tgenabled = 'A'
			AND t.tgtype = want.timing AND t.tgdeferrable = want.deferred AND t.tginitdeferred = want.deferred
			AND NOT t.tgisinternal AND t.tgnargs = 0 AND t.tgqual IS NULL AND t.tgattr = ''::int2vector
			AND n.nspname = 'iori_workload_fence' AND p.proname = want.name AND p.pronargs = 0
			AND l.lanname = 'plpgsql' AND p.prokind = 'f' AND p.prorettype = 'pg_catalog.trigger'::regtype
			AND NOT p.prosecdef AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex') = want.body_hash
		)
	)`
	var indexes, references, triggers bool
	if err := conn.QueryRow(ctx, query, durableWriteHash, nextHeadHash).Scan(&indexes, &references, &triggers); err != nil {
		return fmt.Errorf("%w: check journal schema: %w", ErrUnavailable, err)
	}
	if !indexes || !references || !triggers {
		return fmt.Errorf("%w: journal PostgreSQL schema differs from the runtime contract (indexes=%t, references=%t, triggers=%t)",
			ErrUnavailable, indexes, references, triggers)
	}
	return nil
}
