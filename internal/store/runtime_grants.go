// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var (
	errRuntimeGrants    = errors.New("Iori runtime schema or PostgreSQL permissions are unavailable")
	runtimeSchemaDigest = runtimeMigrationDigest()
)

// ObserveAPIRuntimeGrants verifies the serving login and the required schema
// prefix on the primary already admitted by the WAL controller.
func ObserveAPIRuntimeGrants(ctx context.Context, db QueryRower) (uint32, uint32, error) {
	return ObserveRuntimeLogin(ctx, db, "iori", "iori_api", false)
}

// ObserveAPIReportGrants verifies the report login and the required schema
// prefix on the primary already admitted by the WAL controller.
func ObserveAPIReportGrants(ctx context.Context, db QueryRower) (uint32, uint32, error) {
	return ObserveRuntimeLogin(ctx, db, "iori", "iori_api_report", true)
}

// ObserveRuntimeLogin returns the database and runtime login OIDs from one
// catalog and migration-ledger snapshot. Use fixed database and login names
// in callers. The observer needs only the readiness view and PostgreSQL catalogs.
func ObserveRuntimeLogin(ctx context.Context, db QueryRower, database, login string, report bool) (uint32, uint32, error) {
	if ctx == nil || db == nil {
		return 0, 0, errRuntimeGrants
	}
	// Check the login by OID. The report-specific checks mirror
	// iori.is_barrier_verifier without changing the observer's session role.
	const query = `SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login ON login.rolname::text = $2
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_runtime'
	JOIN pg_catalog.pg_roles AS owner ON owner.rolname = 'iori_owner'
	JOIN pg_catalog.pg_roles AS resolver ON resolver.rolname = 'iori_resolver'
	LEFT JOIN pg_catalog.pg_roles AS verifier ON verifier.rolname = 'iori_barrier_verifier'
	JOIN pg_catalog.pg_namespace AS store_schema ON store_schema.nspname = 'iori' AND store_schema.nspowner = owner.oid
	JOIN pg_catalog.pg_class AS ledger ON ledger.relnamespace = store_schema.oid AND ledger.relname = 'schema_migrations'
	JOIN pg_catalog.pg_namespace AS readiness_schema ON readiness_schema.nspname = 'iori_api_readiness'
		AND readiness_schema.nspowner = owner.oid
	JOIN pg_catalog.pg_class AS readiness ON readiness.relnamespace = readiness_schema.oid AND readiness.relname = 'schema_migrations'
	WHERE db.datname = pg_catalog.current_database() AND db.datname::text = $1
		AND login.rolcanlogin
		AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, store_schema.oid, 'USAGE')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS extra
			WHERE ((extra.oid IN (owner.oid, resolver.oid) OR extra.rolname IN ('pg_database_owner',
				'pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program'))
				AND pg_catalog.pg_has_role(login.oid, extra.oid, 'MEMBER'))
			OR ((extra.rolsuper OR extra.rolbypassrls OR extra.rolcreaterole OR extra.rolcreatedb OR extra.rolreplication)
				AND pg_catalog.pg_has_role(login.oid, extra.oid, 'SET'))
		)
		AND CASE WHEN $3::boolean THEN
			verifier.oid IS NOT NULL
			AND NOT (verifier.rolcanlogin OR verifier.rolsuper OR verifier.rolbypassrls
				OR verifier.rolcreaterole OR verifier.rolcreatedb OR verifier.rolreplication)
			AND pg_catalog.pg_has_role(login.oid, verifier.oid, 'USAGE')
			AND NOT pg_catalog.pg_has_role(runtime.oid, verifier.oid, 'MEMBER')
			AND NOT pg_catalog.pg_has_role(resolver.oid, verifier.oid, 'MEMBER')
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.member = verifier.oid)
			AND EXISTS (SELECT FROM pg_catalog.pg_proc AS predicate
				WHERE predicate.pronamespace = store_schema.oid AND predicate.proname = 'is_barrier_verifier'
					AND predicate.prokind = 'f' AND predicate.pronargs = 0
					AND pg_catalog.has_function_privilege(login.oid, predicate.oid, 'EXECUTE'))
		ELSE NOT COALESCE(pg_catalog.pg_has_role(login.oid, verifier.oid, 'MEMBER'), false) END
		AND ledger.relowner = owner.oid AND ledger.relkind = 'r' AND ledger.relpersistence = 'p'
		AND NOT (ledger.relrowsecurity OR ledger.relforcerowsecurity)
		AND readiness.relowner = owner.oid AND readiness.relkind = 'v' AND readiness.relpersistence = 'p'
		AND pg_catalog.pg_relation_is_updatable(readiness.oid, true) = 0
		AND ARRAY(SELECT att.attname FROM pg_catalog.pg_attribute AS att
			WHERE att.attrelid = readiness.oid AND att.attnum > 0 AND NOT att.attisdropped ORDER BY att.attnum)
			= ARRAY['version', 'checksum']::pg_catalog.name[]
		AND EXISTS (SELECT FROM pg_catalog.pg_rewrite AS rule
			JOIN pg_catalog.pg_depend AS dependency ON dependency.objid = rule.oid
				AND dependency.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass
				AND dependency.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
			WHERE rule.ev_class = readiness.oid AND rule.rulename = '_RETURN' AND dependency.refobjid = ledger.oid)
		AND (SELECT pg_catalog.count(*) = $5 AND pg_catalog.bool_and(checksum IS NOT NULL AND pg_catalog.octet_length(checksum) = 32)
			AND pg_catalog.sha256(pg_catalog.string_agg(pg_catalog.int8send(version) || checksum, ''::bytea ORDER BY version)) = $6
			FROM iori_api_readiness.schema_migrations WHERE version <= $4)`
	var databaseOID, loginOID uint32
	latest := migrations[len(migrations)-1].version
	if err := db.QueryRow(ctx, query, database, login, report, latest, int64(len(migrations)), runtimeSchemaDigest[:]).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errRuntimeGrants
	}
	return databaseOID, loginOID, nil
}
