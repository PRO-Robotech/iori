// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errProjectionJournalGrants = errors.New("Vault projection journal schema or PostgreSQL permissions are unavailable")

// ObserveProjectionReaderGrants returns the current database OID and the
// dedicated proof login OID when the journal and the login's ACL match.
// The WAL observer requires only access to PostgreSQL catalogs.
func ObserveProjectionReaderGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeProjectionJournalGrants(ctx, q, false)
}

// ObserveProjectionWriterGrants returns the database and writer login OIDs
// verified with the journal permissions and durability settings.
func ObserveProjectionWriterGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeProjectionJournalGrants(ctx, q, true)
}

func observeProjectionJournalGrants(ctx context.Context, q QueryRower, writer bool) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errProjectionJournalGrants
	}
	const query = `WITH journal_schema AS (
		SELECT oid, nspowner FROM pg_catalog.pg_namespace WHERE nspname = 'iori_vault_projection'
	), argument_types AS (
		SELECT 'pg_catalog.text'::pg_catalog.regtype::pg_catalog.oid AS text_type,
			'pg_catalog.uuid'::pg_catalog.regtype::pg_catalog.oid AS uuid_type,
			'pg_catalog.int8'::pg_catalog.regtype::pg_catalog.oid AS bigint_type
	), expected_calls(name, args, writes) AS (
		SELECT entry.* FROM argument_types AS arg CROSS JOIN LATERAL (VALUES
			('begin_application', ARRAY[arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.uuid_type, arg.bigint_type, arg.uuid_type], true),
			('finish_application', ARRAY[arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.uuid_type, arg.bigint_type, arg.text_type], true),
			('read_applied', ARRAY[arg.text_type, arg.text_type, arg.text_type], false),
			('read_head', ARRAY[arg.text_type, arg.text_type, arg.text_type], false)
		) AS entry
	), journal_calls AS (
		SELECT code.oid, code.prosecdef, code.proowner, code.proconfig, entry.writes
		FROM journal_schema AS schema JOIN pg_catalog.pg_proc AS code ON code.pronamespace = schema.oid
		JOIN expected_calls AS entry ON code.proname = entry.name AND code.prokind = 'f'
			AND ARRAY(SELECT pg_catalog.unnest(code.proargtypes)) = entry.args
	)
	SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login
		ON login.rolname = CASE WHEN $1 THEN session_user ELSE 'iori_vault_projection_proof' END
	JOIN pg_catalog.pg_roles AS runtime
		ON runtime.rolname = CASE WHEN $1 THEN 'iori_vault_projection_runtime' ELSE 'iori_vault_projection_reader' END
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	CROSS JOIN journal_schema AS schema
	JOIN pg_catalog.pg_class AS history ON history.relnamespace = schema.oid AND history.relname = 'revisions'
	WHERE db.datname = pg_catalog.current_database()
		AND (NOT $1 OR (current_user = session_user AND pg_catalog.current_setting('fsync') = 'on'
			AND pg_catalog.current_setting('full_page_writes') = 'on'))
		AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS extra
			WHERE extra.oid NOT IN (login.oid,runtime.oid) AND pg_catalog.pg_has_role(login.oid,extra.oid,'MEMBER'))
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND history.relkind = 'r' AND history.relpersistence = 'p' AND NOT history.relrowsecurity
		AND (SELECT count(*) = 4 FROM journal_calls AS entry
			WHERE entry.prosecdef AND entry.proowner = schema.nspowner
			AND entry.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.has_function_privilege(login.oid, entry.oid, 'EXECUTE') = ($1 OR NOT entry.writes))
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program',
					'iori_runtime', 'iori_resolver', 'iori_owner', 'iori_vault_route_runtime')
				OR role.rolname = CASE WHEN $1 THEN 'iori_vault_projection_reader' ELSE 'iori_vault_projection_runtime' END
				OR role.oid IN (db.datdba, schema.nspowner, history.relowner)
				OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, history.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, history.oid, 'SELECT, INSERT, UPDATE')
				OR (NOT $1 AND EXISTS (SELECT FROM journal_calls AS entry WHERE entry.writes
					AND pg_catalog.has_function_privilege(role.oid, entry.oid, 'EXECUTE'))))
		)`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, writer).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errProjectionJournalGrants
	}
	return databaseOID, loginOID, nil
}
