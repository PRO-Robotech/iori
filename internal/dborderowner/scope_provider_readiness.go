// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// ConfirmScopeProviderReadiness verifies the registrar's ability to provision
// and enroll a scoped role pair for the installed registry. It checks the
// catalog and installation marker in one read-only, WAL-confirmed snapshot.
func ConfirmScopeProviderReadiness(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority, installation string) error {
	if ctx == nil || db == nil || db.ConnConfig == nil || db.ConnConfig.User != scopeRegistrarLogin ||
		db.ConnConfig.Password != "" || wal == nil || !jwsv1.ValidID(installation) {
		return ErrInvalid
	}
	registry, err := openRegistry(ctx, db, Config{}, wal, checkScopeRegistrarRole)
	if err != nil {
		return store.WrapPostgresStartupError(ErrUnavailable, "connect database order registrar", err)
	}
	defer registry.Close()

	phase := "open database order WAL snapshot"
	err = store.WithWAL(ctx, registry.pool, wal, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		phase = "check database order provider privileges"
		var ready bool
		if err := tx.QueryRow(ctx, scopeProviderReadinessSQL).Scan(&ready); err != nil {
			return false, err
		}
		if !ready {
			return false, ErrUnavailable
		}
		phase = "match database order installation"
		var matches bool
		const match = `SELECT iori_db_order.scope_provider_installation_matches($1)`
		if err := tx.QueryRow(ctx, match, installation).Scan(&matches); err != nil {
			return false, err
		}
		if !matches {
			return false, ErrUnavailable
		}
		phase = "confirm database order WAL snapshot"
		return true, nil
	})
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return store.WrapPostgresStartupError(ErrUnavailable, phase, err)
	}
	return nil
}

// These are the catalog prerequisites for provisioning, enrolling, and
// authorizing scoped logins. Readiness requires no Environment.
const scopeProviderReadinessSQL = `WITH role_groups AS (
	SELECT g.oid, g.rolname, g.rolname = 'iori_db_order_metadata' AS reader,
		pg_catalog.has_database_privilege(g.oid, current_database(), 'CONNECT') AS can_connect,
		pg_catalog.has_function_privilege(g.oid, 'pg_catalog.pg_control_system()', 'EXECUTE') AS can_sample_wal
	FROM pg_catalog.pg_roles AS g
	WHERE g.rolname IN ('iori_db_order_runtime', 'iori_db_order_effect_runtime', 'iori_db_order_metadata')
		AND NOT (g.rolcanlogin OR g.rolinherit OR g.rolsuper OR g.rolbypassrls
			OR g.rolcreaterole OR g.rolcreatedb OR g.rolreplication)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS parent WHERE parent.member = g.oid)
		AND NOT pg_catalog.has_database_privilege(g.oid, current_database(), 'CREATE, TEMPORARY')
		AND NOT pg_catalog.has_schema_privilege(g.oid, 'iori_db_order', 'CREATE')
)
SELECT EXISTS (
	SELECT FROM pg_catalog.pg_roles AS provider
	JOIN pg_catalog.pg_namespace AS registry ON registry.nspname = 'iori_db_order'
	JOIN role_groups AS writer ON writer.rolname = 'iori_db_order_runtime'
	JOIN role_groups AS reader ON reader.rolname = 'iori_db_order_metadata'
	JOIN pg_catalog.pg_proc AS authority ON authority.oid =
		pg_catalog.to_regprocedure('iori_db_order.authorize_scope(pg_catalog.text,pg_catalog.text,pg_catalog.text,pg_catalog.text,pg_catalog.text,pg_catalog.bool)')
	-- The registrar cannot resolve names through the application schema.
	-- Catalog OIDs let it verify the definer's privileges without schema access.
	JOIN pg_catalog.pg_namespace AS app ON app.nspname = 'iori'
	JOIN pg_catalog.pg_proc AS resolver ON resolver.pronamespace = app.oid
		AND resolver.proname = 'locate_environment_registration'
		AND resolver.pronargs = 1 AND resolver.proargtypes[0] = 'pg_catalog.text'::pg_catalog.regtype
		AND resolver.prokind = 'f' AND resolver.prosecdef
	JOIN pg_catalog.pg_proc AS allocate ON allocate.oid =
		pg_catalog.to_regprocedure('iori_db_order.allocate_scope_provider_pair(text,text,text,text,text)')
	JOIN pg_catalog.pg_proc AS confirm ON confirm.oid =
		pg_catalog.to_regprocedure('iori_db_order.confirm_scope_provider_pair(text,text,text,text,text,bigint,oid,text,oid,text)')
	JOIN pg_catalog.pg_proc AS enroll ON enroll.oid =
		pg_catalog.to_regprocedure('iori_db_order.change_scope_enrollment(boolean,text,text,text,text,text,bigint,oid,text,oid,text,text)')
	JOIN pg_catalog.pg_proc AS installation_match ON installation_match.oid =
		pg_catalog.to_regprocedure('iori_db_order.scope_provider_installation_matches(text)')
	WHERE provider.rolname = 'iori_db_order_scope_provider' AND provider.rolcreaterole
		AND NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('transaction_read_only') = 'on'
		AND NOT (provider.rolcanlogin OR provider.rolinherit OR provider.rolsuper OR provider.rolbypassrls
			OR provider.rolcreatedb OR provider.rolreplication)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership WHERE membership.roleid = provider.oid)
		AND allocate.prokind = 'f' AND allocate.prosecdef AND allocate.proowner = provider.oid
		AND confirm.prokind = 'f' AND confirm.prosecdef AND confirm.proowner = provider.oid
		AND enroll.prokind = 'f' AND enroll.prosecdef AND enroll.proowner = registry.nspowner
		AND installation_match.prokind = 'f' AND installation_match.prosecdef
		AND installation_match.provolatile = 's' AND installation_match.proowner = provider.oid
		AND authority.proowner = registry.nspowner AND authority.prokind = 'f'
		AND authority.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
		AND authority.proisstrict AND authority.provolatile = 's' AND NOT authority.prosecdef
		AND NOT authority.proretset AND NOT authority.proleakproof
		AND authority.pronargdefaults = 0 AND authority.provariadic = 0
		AND authority.prorettype = 'pg_catalog.bool'::pg_catalog.regtype
		AND authority.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.has_schema_privilege(writer.oid, registry.oid, 'USAGE')
		AND pg_catalog.has_schema_privilege(reader.oid, registry.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(writer.oid, authority.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(reader.oid, authority.oid, 'EXECUTE')
		AND (` + metadataGrantsSQL + `)
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(registry.nspacl) AS acl WHERE acl.grantee = 0)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.aclexplode(coalesce(authority.proacl, pg_catalog.acldefault('f', authority.proowner))) AS acl
			WHERE acl.grantee <> authority.proowner
				AND (acl.grantee NOT IN (writer.oid, reader.oid) OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
		AND pg_catalog.has_function_privilege(session_user, allocate.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, confirm.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, enroll.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, installation_match.oid, 'EXECUTE')
		AND pg_catalog.has_schema_privilege(provider.oid, registry.oid, 'USAGE')
		AND pg_catalog.has_schema_privilege(provider.oid, app.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(provider.oid, resolver.oid, 'EXECUTE')
		AND pg_catalog.has_table_privilege(provider.oid, 'iori_db_order.scope_provider_installation', 'SELECT')
		AND pg_catalog.has_table_privilege(provider.oid, 'iori_db_order.scope_provider_pairs', 'SELECT')
		AND pg_catalog.has_table_privilege(provider.oid, 'iori_db_order.scope_provider_pairs', 'INSERT')
		AND pg_catalog.has_table_privilege(provider.oid, 'iori_db_order.scope_provider_enrollments', 'SELECT')
		AND pg_catalog.has_table_privilege(provider.oid, 'iori_db_order.scope_provider_passwordless', 'SELECT')
		AND pg_catalog.has_table_privilege(enroll.proowner, 'iori_db_order.scope_provider_pairs', 'SELECT')
		AND pg_catalog.has_function_privilege(enroll.proowner, confirm.oid, 'EXECUTE')
		AND (SELECT count(*) = 3
			AND pg_catalog.bool_or(can_connect) FILTER (WHERE reader)
			AND pg_catalog.bool_or(can_sample_wal) FILTER (WHERE reader)
			AND pg_catalog.bool_or(can_connect) FILTER (WHERE NOT reader)
			AND pg_catalog.bool_or(can_sample_wal) FILTER (WHERE NOT reader)
			FROM role_groups AS g
			WHERE EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership
				WHERE membership.roleid = g.oid AND membership.member = provider.oid
					AND membership.admin_option AND NOT membership.inherit_option AND NOT membership.set_option))
)`

// Observe the static registry contract before advertising the service, even
// when no Environment, application login or order has been created yet. The
// registrar needs only the catalog. It never assumes the reader role.
const metadataGrantsSQL = `
	(SELECT count(*) = 2 AND bool_and(fn.prokind = 'f' AND fn.proowner = registry.nspowner
		AND fn.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
		AND fn.proisstrict AND fn.provolatile = 's' AND NOT fn.proretset AND NOT fn.proleakproof
		AND fn.prorettype = 'pg_catalog.bool'::pg_catalog.regtype
		AND fn.pronargdefaults = 0 AND fn.provariadic = 0
		AND fn.prosecdef = (fn.proname = 'metadata_scope_login')
		AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.has_function_privilege(reader.oid, fn.oid, 'EXECUTE')
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(fn.proacl, pg_catalog.acldefault('f', fn.proowner))) AS acl
			WHERE acl.grantee <> fn.proowner AND (acl.grantee <> reader.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable)))
	 FROM pg_catalog.pg_proc AS fn
	 WHERE fn.oid IN (pg_catalog.to_regprocedure('iori_db_order.metadata_scope_login(text,text,text,text,text)'),
		 pg_catalog.to_regprocedure('iori_db_order.authorize_metadata_read(text,text,text,text,text)')))
	AND (SELECT count(*) = 3 AND bool_and(rel.relkind = 'r' AND rel.relpersistence = 'p'
		AND rel.relowner = registry.nspowner AND rel.relrowsecurity AND rel.relforcerowsecurity
		AND pg_catalog.has_table_privilege(reader.oid, rel.oid, 'SELECT')
		AND (SELECT count(*) = 1 AND bool_and(p.polname = 'scoped_metadata' AND p.polpermissive AND p.polcmd = 'r'
			AND p.polroles = ARRAY[reader.oid] AND p.polwithcheck IS NULL
			AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) =
				'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)')
			FROM pg_catalog.pg_policy AS p WHERE p.polrelid = rel.oid
			AND (reader.oid = ANY(p.polroles) OR 0::oid = ANY(p.polroles))))
	 FROM pg_catalog.pg_class AS rel WHERE rel.relnamespace = registry.oid
		AND rel.relname IN ('orders','resources','publications'))
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel WHERE rel.relnamespace = registry.oid
		AND rel.relkind IN ('r','p','v','m','f')
		AND (rel.relowner = reader.oid OR pg_catalog.has_table_privilege(reader.oid, rel.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
			OR pg_catalog.has_any_column_privilege(reader.oid, rel.oid, 'INSERT, UPDATE, REFERENCES')
			OR (rel.relname NOT IN ('orders','resources','publications')
				AND pg_catalog.has_any_column_privilege(reader.oid, rel.oid, 'SELECT'))))
`
