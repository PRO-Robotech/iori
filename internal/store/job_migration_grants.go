// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errJobMigrationGrants = errors.New("Job migration journal schema or PostgreSQL permissions are unavailable")

// ObserveJobMigrationGrants returns the database and writer login OIDs when
// the installed catalog permits the journal transitions and reconciliation.
func ObserveJobMigrationGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobMigrationGrants(ctx, q, ContractJobMigration, false)
}

// ObserveJobMigrationReaderGrants returns the database and the independent
// OpenBao lease reader login OIDs when the journal's exact readback is installed.
func ObserveJobMigrationReaderGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobMigrationGrants(ctx, q, ContractJobMigrationReader, true)
}

func observeJobMigrationGrants(ctx context.Context, q QueryRower, contract DatabaseContract, readOnly bool) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errJobMigrationGrants
	}
	// The observer has no USAGE on the journal schema. Resolve routines and
	// their argument types from pg_catalog, then check ACLs using only OIDs.
	const query = `WITH argument_types AS (
		SELECT 'pg_catalog.text'::pg_catalog.regtype::pg_catalog.oid AS text_type,
			'pg_catalog.jsonb'::pg_catalog.regtype::pg_catalog.oid AS jsonb_type,
			'pg_catalog.int8'::pg_catalog.regtype::pg_catalog.oid AS int8_type,
			'pg_catalog.int4'::pg_catalog.regtype::pg_catalog.oid AS int4_type,
			'pg_catalog.uuid'::pg_catalog.regtype::pg_catalog.oid AS uuid_type
	), expected_routines AS (
		SELECT spec.* FROM argument_types AS arg CROSS JOIN LATERAL (VALUES
			('transition', ARRAY[arg.text_type, arg.jsonb_type, arg.int8_type, arg.int8_type, arg.int8_type], 'plpgsql', true,
				'cc196a2be08a00844ed66b46be301eb21e4cc94e06c432269ee25ef12d7f868f'),
			('revocable', ARRAY[arg.int4_type], 'sql', false,
				'dfdc273d25579306af8c54edf37047ea29f3ab350581f13d250c3d866f1151f3'),
			('read_lease', ARRAY[arg.jsonb_type], 'sql', false,
				'68250b3b9c2c301c1177f2c5fd0d2a744bfe9abadaa25d0169eadd1baafd5544'),
			('remember_network', ARRAY[arg.jsonb_type, arg.jsonb_type, arg.int8_type, arg.int8_type], 'plpgsql', true,
				'bbe079a5dbaf415a074376406e5b7f39f9181445b00af040e0cc57b973c06233'),
			('network_intents', ARRAY[arg.uuid_type, arg.int4_type], 'sql', false,
				'7ffd0c1e8287f1e7d07ac2139575390df9efc3d84d161adb4f7c1f922fb9d042'),
			('network_intent', ARRAY[arg.uuid_type], 'sql', true,
				'f60ac7ffe43138987ba4c5cd3e646244f689d613c6434a317f1ab3e288c03c8a')
		) AS spec(name, arguments, language, use_utc, body_digest)
	)
	SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	CROSS JOIN pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_roles AS writer
	CROSS JOIN pg_catalog.pg_roles AS reader
	CROSS JOIN pg_catalog.pg_roles AS owner
	JOIN pg_catalog.pg_namespace AS ns ON ns.nspowner = owner.oid AND ns.nspname = 'iori_job_migration'
	JOIN pg_catalog.pg_class AS leases ON leases.relnamespace = ns.oid AND leases.relname = 'leases'
	CROSS JOIN LATERAL (SELECT CASE WHEN $2::pg_catalog.bool THEN reader.oid ELSE writer.oid END AS oid) AS runtime
	WHERE db.datname = pg_catalog.current_database() AND db.datname = 'iori' AND NOT pg_catalog.pg_is_in_recovery()
		AND login.rolname = $1::pg_catalog.name AND writer.rolname = 'iori_job_migration_runtime'
		AND reader.rolname = 'iori_job_migration_read' AND owner.rolname = 'iori_job_migration_owner'
		AND login.rolcanlogin AND NOT writer.rolcanlogin AND NOT reader.rolcanlogin AND NOT owner.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.member IN (login.oid, writer.oid, reader.oid, owner.oid)
			AND (m.member <> login.oid OR m.roleid <> runtime.oid OR m.admin_option))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS r WHERE r.oid IN (login.oid, writer.oid, reader.oid, owner.oid)
			AND (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication
				OR pg_catalog.has_database_privilege(r.oid, db.oid, 'CREATE')))
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, ns.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(login.oid, ns.oid, 'CREATE')
		AND leases.relowner = owner.oid AND leases.relkind = 'r' AND leases.relpersistence = 'p' AND NOT leases.relrowsecurity
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_trigger AS t WHERE t.tgrelid = leases.oid AND NOT t.tgisinternal)
		AND NOT pg_catalog.has_table_privilege(login.oid, leases.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
		AND NOT pg_catalog.has_any_column_privilege(login.oid, leases.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
		AND EXISTS (SELECT FROM pg_catalog.pg_proc AS p JOIN pg_catalog.pg_namespace AS catalog ON catalog.oid = p.pronamespace
			WHERE catalog.nspname = 'pg_catalog' AND p.proname = 'pg_control_system' AND p.prokind = 'f' AND p.pronargs = 0
				AND pg_catalog.has_function_privilege(login.oid, p.oid, 'EXECUTE'))
		AND (SELECT pg_catalog.count(*) = (SELECT pg_catalog.count(*) FROM expected_routines) AND pg_catalog.bool_and((
			p.proowner = owner.oid AND p.prosecdef AND p.proisstrict AND p.prokind = 'f'
			AND pg_catalog.has_function_privilege(login.oid, p.oid, 'EXECUTE') = (lane.allowed = runtime.oid)
			AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) AS acl
				WHERE acl.grantee <> owner.oid AND (acl.grantee <> lane.allowed OR acl.is_grantable))
			AND lang.lanname::pg_catalog.text = expected.language AND p.proconfig = CASE WHEN expected.use_utc
				THEN ARRAY['search_path=pg_catalog, pg_temp', 'TimeZone=UTC'] ELSE ARRAY['search_path=pg_catalog, pg_temp'] END
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex') = expected.body_digest
			AND (expected.name <> 'network_intent' OR (p.provolatile = 's' AND p.proretset))
		) IS TRUE)
		FROM pg_catalog.pg_proc AS p
		LEFT JOIN expected_routines AS expected ON p.proname::pg_catalog.text = expected.name
			AND ARRAY(SELECT pg_catalog.unnest(p.proargtypes)) = expected.arguments
		JOIN pg_catalog.pg_language AS lang ON lang.oid = p.prolang
		CROSS JOIN LATERAL (SELECT CASE WHEN p.proname = 'read_lease' THEN reader.oid ELSE writer.oid END AS allowed) AS lane
		WHERE p.pronamespace = ns.oid)`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, contract.Login(), readOnly).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errJobMigrationGrants
	}
	return databaseOID, loginOID, nil
}
