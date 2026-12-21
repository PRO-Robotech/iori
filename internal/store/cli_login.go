// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errCLILoginGrants = errors.New("durable CLI session schema or PostgreSQL permissions are unavailable")

// ObserveCLILoginGrants returns database and API login OIDs when the CLI session
// objects and iori_api's access match the migration. The controller runs this
// query on its verified WAL observer connection. Catalog OIDs let it resolve
// the objects without USAGE on the Iori schema.
func ObserveCLILoginGrants(ctx context.Context, db QueryRower) (uint32, uint32, error) {
	if ctx == nil || db == nil {
		return 0, 0, errCLILoginGrants
	}
	const query = `SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login ON login.rolname = 'iori_api'
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_runtime'
	JOIN pg_catalog.pg_roles AS owner ON owner.rolname = 'iori_owner'
	JOIN pg_catalog.pg_roles AS resolver ON resolver.rolname = 'iori_resolver'
	JOIN pg_catalog.pg_namespace AS ns ON ns.nspname = 'iori' AND ns.nspowner = owner.oid
	WHERE db.datname = 'iori' AND db.datname = pg_catalog.current_database()
		AND login.rolcanlogin
		AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS extra
			WHERE (extra.rolname IN ('iori_owner', 'iori_resolver', 'iori_barrier_verifier', 'pg_database_owner', 'pg_read_all_data',
					'pg_write_all_data', 'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
				AND pg_catalog.pg_has_role(login.oid, extra.oid, 'MEMBER'))
			OR ((extra.rolsuper OR extra.rolbypassrls OR extra.rolcreaterole OR extra.rolcreatedb OR extra.rolreplication)
				AND pg_catalog.pg_has_role(login.oid, extra.oid, 'SET'))
		)
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, ns.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(login.oid, ns.oid, 'CREATE')
		AND (SELECT count(*) = 2 AND bool_and(
			c.relkind = 'r' AND c.relpersistence = 'p' AND c.relowner = owner.oid
			AND c.relrowsecurity AND c.relforcerowsecurity
			AND pg_catalog.has_table_privilege(login.oid, c.oid, 'SELECT')
			AND pg_catalog.has_table_privilege(login.oid, c.oid, 'INSERT')
			AND pg_catalog.has_table_privilege(login.oid, c.oid, 'UPDATE')
			AND pg_catalog.has_table_privilege(login.oid, c.oid, 'DELETE')
			AND NOT pg_catalog.has_table_privilege(login.oid, c.oid, 'TRUNCATE, TRIGGER, MAINTAIN')
			AND NOT pg_catalog.has_any_column_privilege(login.oid, c.oid, 'REFERENCES')
			AND NOT pg_catalog.has_table_privilege(resolver.oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE')
			AND NOT EXISTS (
				SELECT FROM pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) AS acl
				WHERE acl.grantee <> owner.oid AND (acl.grantee <> runtime.oid OR acl.is_grantable
					OR acl.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
			)
			AND NOT EXISTS (
				SELECT FROM pg_catalog.pg_attribute AS a
				CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) AS acl
				WHERE a.attrelid = c.oid AND acl.grantee <> owner.oid
			)
			AND (SELECT count(*) = 2 AND bool_and(p.polpermissive AND p.polcmd = '*' AND (
				(p.polname = 'schema_owner' AND p.polroles = ARRAY[owner.oid]
					AND pg_catalog.pg_get_expr(p.polqual, c.oid) = 'true' AND p.polwithcheck IS NULL)
				OR (p.polname = 'cli_login_scope' AND p.polroles = ARRAY[runtime.oid]
					AND pg_catalog.pg_get_expr(p.polqual, c.oid) = $1
					AND pg_catalog.pg_get_expr(p.polwithcheck, c.oid) = $1)
			) IS TRUE) FROM pg_catalog.pg_policy AS p WHERE p.polrelid = c.oid)
		) FROM pg_catalog.pg_class AS c
		WHERE c.relnamespace = ns.oid AND c.relname IN ('cli_login_sessions', 'cli_login_windows'))
		AND EXISTS (
			SELECT FROM pg_catalog.pg_proc AS prune
			WHERE prune.pronamespace = ns.oid AND prune.proname = 'prune_cli_login'
				AND prune.prokind = 'f' AND prune.pronargs = 0 AND prune.prosecdef
				AND prune.proowner = owner.oid AND prune.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
				AND pg_catalog.has_function_privilege(login.oid, prune.oid, 'EXECUTE')
				AND NOT pg_catalog.has_function_privilege(resolver.oid, prune.oid, 'EXECUTE')
				AND NOT EXISTS (
					SELECT FROM pg_catalog.aclexplode(coalesce(prune.proacl, pg_catalog.acldefault('f', prune.proowner))) AS acl
					WHERE acl.grantee <> owner.oid AND (acl.grantee <> runtime.oid OR acl.is_grantable
						OR acl.privilege_type <> 'EXECUTE')
				)
		)`
	const scopePolicy = "(encode(scope, 'hex'::text) = current_setting('iori.cli_login_scope'::text, true))"
	var oid, login uint32
	if err := db.QueryRow(ctx, query, scopePolicy).Scan(&oid, &login); err != nil || oid == 0 || login == 0 {
		return 0, 0, errCLILoginGrants
	}
	return oid, login, nil
}
