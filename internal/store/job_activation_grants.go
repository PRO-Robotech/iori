// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errJobActivationGrants = errors.New("native Job activation schema or PostgreSQL permissions are unavailable")

const (
	jobActivationPlanSHA256  = "fd5ec9cce32175b1c90b0a26afc22c23a3a7dc4be84f68be9e2954ad4c920f53"
	jobActivationBaseSHA256  = "fe939d78bb5f82289c3ff49a2600ddeb452ea23348a1822060b4ccc73162f3ea"
	jobActivationWALSHA256   = "761c5801c8bfbb50bc496641848a1013d9b33b44ecb1e5665584d7d3255ae3cb"
	jobActivationGuardSHA256 = "8303f033613bc1af35c616ed0e7d2b824d87a7dcb6e03daa924b8f392ee611c8"
)

// ObserveJobActivationGrants returns the database and installed activation
// login OIDs when the dedicated login can execute only the plan-bound authority.
// The observer reads the catalog by OID without USAGE on the Job schemas.
func ObserveJobActivationGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errJobActivationGrants
	}
	const query = `WITH login AS (
		SELECT oid, rolcanlogin FROM pg_catalog.pg_roles WHERE rolname = $1::pg_catalog.name
	), reachable AS (
		SELECT role.oid, role.rolsuper, role.rolbypassrls, role.rolcreaterole, role.rolcreatedb, role.rolreplication
		FROM pg_catalog.pg_roles AS role CROSS JOIN login
		WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
	), job_schemas AS (
		SELECT oid, nspname, nspowner FROM pg_catalog.pg_namespace
		WHERE nspname IN ('iori_job_ledger', 'iori_job_plan', 'iori_job_issuance', 'iori_job_issuance_native')
	), argument_types AS (
		SELECT 'pg_catalog.text'::pg_catalog.regtype::pg_catalog.oid AS text_type,
			'pg_catalog.uuid'::pg_catalog.regtype::pg_catalog.oid AS uuid_type,
			'pg_catalog.int8'::pg_catalog.regtype::pg_catalog.oid AS int8_type,
			'pg_catalog.timestamptz'::pg_catalog.regtype::pg_catalog.oid AS time_type,
			'pg_catalog.void'::pg_catalog.regtype::pg_catalog.oid AS void_type,
			'pg_catalog.trigger'::pg_catalog.regtype::pg_catalog.oid AS trigger_type
	), routines AS (
		SELECT fn.oid, ns.oid AS schema_oid, ns.nspname, fn.proname
		FROM argument_types AS arg
		CROSS JOIN LATERAL (VALUES
			('iori_job_ledger', 'activate_job_pod_admission_for_plan',
				ARRAY[arg.text_type, arg.text_type, arg.text_type, arg.uuid_type, arg.text_type, arg.text_type, arg.uuid_type,
					arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.int8_type, arg.int8_type, arg.text_type,
					arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.time_type],
				arg.uuid_type, true, $2::pg_catalog.text),
			('iori_job_ledger', 'activate_job_pod_admission',
				ARRAY[arg.text_type, arg.text_type, arg.text_type, arg.uuid_type, arg.text_type, arg.text_type, arg.uuid_type],
				arg.uuid_type, true, $3::pg_catalog.text),
			('iori_job_ledger', 'require_durable_write', ARRAY[]::pg_catalog.oid[], arg.void_type, false, $4::pg_catalog.text),
			('iori_job_ledger', 'guard_pod_admission_activation', ARRAY[]::pg_catalog.oid[], arg.trigger_type, false, $5::pg_catalog.text),
			('iori_job_plan', 'guard_approval', ARRAY[]::pg_catalog.oid[], arg.trigger_type, false, $6::pg_catalog.text),
			('iori_job_plan', 'guard_migration_approval', ARRAY[]::pg_catalog.oid[], arg.trigger_type, false, $7::pg_catalog.text)
		) AS want(schema_name, routine_name, input_types, result_type, definer, body_digest)
		JOIN job_schemas AS ns ON ns.nspname = want.schema_name
		JOIN pg_catalog.pg_proc AS fn ON fn.pronamespace = ns.oid AND fn.proname = want.routine_name
		JOIN pg_catalog.pg_language AS lang ON lang.oid = fn.prolang
		WHERE fn.proowner = ns.nspowner AND lang.lanname = 'plpgsql'
			AND fn.prokind = 'f' AND fn.prosecdef = want.definer AND fn.provolatile = 'v'
			AND NOT fn.proretset AND NOT fn.proisstrict AND fn.prorettype = want.result_type
			AND fn.provariadic = 0 AND fn.pronargdefaults = 0 AND fn.proallargtypes IS NULL
			AND ARRAY(SELECT pg_catalog.unnest(fn.proargtypes)) = want.input_types
			AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = want.body_digest
	), relations AS (
		SELECT rel.oid, ns.oid AS schema_oid, rel.relname
		FROM job_schemas AS ns JOIN pg_catalog.pg_class AS rel ON rel.relnamespace = ns.oid
		WHERE (ns.nspname, rel.relname) IN (('iori_job_ledger', 'pod_admission_activations'),
			('iori_job_plan', 'approved_plans'), ('iori_job_plan', 'migration_approvals'))
			AND rel.relkind = 'r' AND rel.relpersistence = 'p' AND rel.relowner = ns.nspowner
			AND NOT rel.relrowsecurity AND NOT rel.relforcerowsecurity
	), expected_guards(relation_name, routine_name, events) AS (VALUES
		('pod_admission_activations', 'guard_pod_admission_activation', 31),
		('approved_plans', 'guard_approval', 31),
		('approved_plans', 'guard_migration_approval', 7),
		('migration_approvals', 'guard_migration_approval', 31)
	)
	SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db CROSS JOIN login
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_job_activation_runtime'
	JOIN routines AS authority ON authority.nspname = 'iori_job_ledger' AND authority.proname = 'activate_job_pod_admission_for_plan'
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = pg_catalog.current_database() AND db.datname = 'iori'
		AND (SELECT count(*) FROM routines) = 6 AND (SELECT count(*) FROM relations) = 3
		AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM reachable AS role WHERE role.oid NOT IN (login.oid, runtime.oid)
			OR role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS edge WHERE edge.admin_option
			AND edge.member IN (SELECT oid FROM reachable))
		AND db.datdba NOT IN (login.oid, runtime.oid)
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND NOT pg_catalog.has_database_privilege(login.oid, db.oid, 'CREATE')
		AND pg_catalog.has_schema_privilege(login.oid, authority.schema_oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM job_schemas AS ns WHERE ns.nspowner IN (login.oid, runtime.oid)
			OR pg_catalog.has_schema_privilege(login.oid, ns.oid, 'CREATE'))
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(login.oid, authority.oid, 'EXECUTE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS other JOIN job_schemas AS ns ON ns.oid = other.pronamespace
			WHERE other.oid <> authority.oid AND (other.proowner IN (login.oid, runtime.oid)
				OR pg_catalog.has_function_privilege(login.oid, other.oid, 'EXECUTE')))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN job_schemas AS ns ON ns.oid = rel.relnamespace
			WHERE rel.relkind IN ('r', 'p', 'v', 'm', 'f') AND (rel.relowner IN (login.oid, runtime.oid)
				OR pg_catalog.has_table_privilege(login.oid, rel.oid,
					'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(login.oid, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
		AND NOT EXISTS (SELECT FROM relations AS rel JOIN pg_catalog.pg_rewrite AS rule ON rule.ev_class = rel.oid)
		AND NOT EXISTS (SELECT FROM relations AS rel JOIN pg_catalog.pg_inherits AS i ON rel.oid IN (i.inhrelid, i.inhparent))
		AND (SELECT count(*) FROM relations AS rel JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = rel.oid
			WHERE NOT t.tgisinternal) = (SELECT count(*) FROM expected_guards)
		AND NOT EXISTS (SELECT FROM expected_guards AS want WHERE NOT EXISTS (
			SELECT FROM relations AS rel JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = rel.oid
			JOIN routines AS guard ON guard.oid = t.tgfoid AND guard.schema_oid = rel.schema_oid
			WHERE rel.relname = want.relation_name AND t.tgname = want.routine_name AND guard.proname = want.routine_name
				AND t.tgenabled = 'A' AND t.tgtype = want.events AND NOT t.tgisinternal AND t.tgconstraint = 0
				AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::pg_catalog.int2vector))`
	var databaseOID, loginOID uint32
	err := q.QueryRow(ctx, query, ContractJobActivation.Login(), jobActivationPlanSHA256, jobActivationBaseSHA256,
		jobActivationWALSHA256, jobActivationGuardSHA256, jobPlanGuardSHA256, jobMigrationApprovalGuardSHA256).
		Scan(&databaseOID, &loginOID)
	if err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errJobActivationGrants
	}
	return databaseOID, loginOID, nil
}
