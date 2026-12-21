// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errJobReadGrants = errors.New("native Job readback schema or PostgreSQL permissions are unavailable")

// ObserveJobPodGrants returns the database and dedicated admitted-Pod reader
// OIDs when the installed PostgreSQL readback contract is intact.
func ObserveJobPodGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobReadGrants(ctx, q, ContractJobPod, "iori_job_pod_reader_runtime", "iori_job_pod_native", "read_admitted_pod",
		"c09eeb33599ad1ce5d74ef4089a16167f643adf26364e34d3ddb28d8f4132db2")
}

// ObserveJobOutcomeGrants returns the database and dedicated Job outcome reader
// OIDs when the installed PostgreSQL readback contract is intact.
func ObserveJobOutcomeGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobReadGrants(ctx, q, ContractJobOutcome, "iori_job_outcome_read_runtime", "iori_job_outcome_native", "read_outcome",
		"2e66ab364846d169741d81499072a6336b4ee1a9bdbd040cd70d00d380cad8d4")
}

func observeJobReadGrants(ctx context.Context, q QueryRower, contract DatabaseContract, runtime, schema, function, bodyDigest string) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errJobReadGrants
	}
	// The controller does not have USAGE on any Job schema. Resolve objects
	// and check effective privileges by OID, including ACLs hidden by that boundary.
	const query = `WITH login AS (
		SELECT oid, rolcanlogin FROM pg_catalog.pg_roles WHERE rolname = $1::pg_catalog.name
	), members AS (
		SELECT role.oid, role.rolname, role.rolsuper, role.rolbypassrls, role.rolcreaterole, role.rolcreatedb, role.rolreplication
		FROM pg_catalog.pg_roles AS role CROSS JOIN login
		WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
	), job_schemas AS (
		SELECT oid, nspname, nspowner FROM pg_catalog.pg_namespace WHERE pg_catalog.left(nspname, 9) = 'iori_job_'
	), argument_types AS (
		SELECT 'pg_catalog.text'::pg_catalog.regtype::pg_catalog.oid AS text_type,
			'pg_catalog.uuid'::pg_catalog.regtype::pg_catalog.oid AS uuid_type,
			'pg_catalog.int8'::pg_catalog.regtype::pg_catalog.oid AS bigint_type
	), expected_guards (reader, schema_name, table_name, trigger_name, trigger_type, security_definer, body_digest) AS (
		VALUES
			(NULL, 'iori_job_ledger', 'gates', 'guard_gate', 23, false,
				'b8d700e02a82d2e2d86b1d8c16adace4f73aebe724a4f8d4f67ef6ed0b6fcfa1'),
			(NULL, 'iori_job_ledger', 'gates', 'guard_gate_base_admission', 23, false,
				'873fc43659b0510cd18ef2e6aef9e20454444aca8f557168119aee10ee3e6535'),
			(NULL, 'iori_job_ledger', 'runs', 'guard_run', 23, false,
				'c7e6784a5af4d16c95c91b2caf7eb0f3a67525f53805cf75fbbfd10990937c03'),
			(NULL, 'iori_job_ledger', 'runs', 'guard_run_base_admission', 7, false,
				'62890b91e58c2f31bccc57f733618606af3ecc35f4864ba7ee03844510d9b8d4'),
			('read_admitted_pod', 'iori_job_ledger', 'runs', 'preregister_pod_admission', 5, true,
				'cc9d725374774e086c62eaa24f0ded0ac21f175260c6f300e02beda4b5cc11df'),
			('read_admitted_pod', 'iori_job_ledger', 'pod_admission_activations', 'guard_pod_admission_activation', 31, false,
				'8303f033613bc1af35c616ed0e7d2b824d87a7dcb6e03daa924b8f392ee611c8'),
			('read_admitted_pod', 'iori_job_ledger', 'pod_admission_lifetimes', 'close_pod_admission_lifetime', 19, true,
				'4f4c6635e964fdc2bc0fbb9c964bb4bb86623f8353001cc1591fbf357db31c3f'),
			('read_admitted_pod', 'iori_job_ledger', 'pod_attempts', 'guard_pod_attempt', 7, true,
				'1199b0e43ef2e6fe9fe5148f634d824124d7099c26e4d1131265e0a080394622'),
			('read_admitted_pod', 'iori_job_plan', 'approved_plans', 'guard_approval', 31, false,
				'4a718247d2fc9ac99c1428bc941cf26d006fe730a98a9fdf26c1e7e60b36a9d4'),
			('read_outcome', 'iori_job_ledger', 'outcomes', 'guard_outcome', 31, false,
				'860b1bfe840f2a191c7b5ad2b4f015eb72627e4f82620e69ab5ca751c00ca95d')
	)
	SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	CROSS JOIN login CROSS JOIN argument_types AS arg CROSS JOIN job_schemas AS schema
	JOIN pg_catalog.pg_proc AS authority ON authority.pronamespace = schema.oid AND authority.proname = $4::pg_catalog.text::pg_catalog.name
	JOIN pg_catalog.pg_language AS lang ON lang.oid = authority.prolang AND lang.lanname = 'sql'
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = $2::pg_catalog.name
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid AND wal.proname = 'pg_control_system'
		AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = 'iori' AND db.datname = pg_catalog.current_database() AND schema.nspname = $3::pg_catalog.name
		AND login.rolcanlogin AND NOT runtime.rolcanlogin AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM members AS m WHERE m.rolname NOT IN ($1::pg_catalog.name, $2::pg_catalog.name)
			OR m.rolsuper OR m.rolbypassrls OR m.rolcreaterole OR m.rolcreatedb OR m.rolreplication)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.member IN (SELECT oid FROM members) AND m.admin_option)
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND NOT pg_catalog.has_database_privilege(login.oid, db.oid, 'CREATE')
		AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(login.oid, schema.oid, 'CREATE')
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(login.oid, authority.oid, 'EXECUTE')
		AND authority.proowner = schema.nspowner AND authority.prokind = 'f' AND authority.prosecdef AND authority.proretset
		AND authority.prorettype = 'pg_catalog.record'::pg_catalog.regtype
		AND authority.provariadic = 0 AND authority.pronargdefaults = 0
		AND ARRAY(SELECT pg_catalog.unnest(authority.proargtypes)) = CASE WHEN $4 = 'read_admitted_pod'
			THEN ARRAY[arg.text_type, arg.uuid_type, arg.text_type, arg.uuid_type, arg.text_type, arg.uuid_type]
			ELSE ARRAY[arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.bigint_type,
				arg.bigint_type, arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.text_type] END
		AND authority.provolatile = 's' AND authority.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(authority.prosrc, 'UTF8')), 'hex') = $5
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS other JOIN job_schemas AS ns ON ns.oid = other.pronamespace
			WHERE other.oid <> authority.oid AND pg_catalog.has_function_privilege(login.oid, other.oid, 'EXECUTE'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN job_schemas AS ns ON ns.oid = rel.relnamespace
			WHERE rel.relkind IN ('r', 'p', 'v', 'm', 'f') AND (pg_catalog.has_table_privilege(login.oid, rel.oid,
				'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(login.oid, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
		AND NOT EXISTS (
			SELECT FROM expected_guards AS expected WHERE (expected.reader IS NULL OR expected.reader = $4::pg_catalog.text)
			AND NOT EXISTS (
				SELECT FROM job_schemas AS ns
				JOIN pg_catalog.pg_class AS rel ON rel.relnamespace = ns.oid
				JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = rel.oid
				JOIN pg_catalog.pg_proc AS guard ON guard.oid = t.tgfoid AND guard.pronamespace = ns.oid
				JOIN pg_catalog.pg_language AS lang ON lang.oid = guard.prolang AND lang.lanname = 'plpgsql'
				WHERE ns.nspname = expected.schema_name::pg_catalog.name AND rel.relname = expected.table_name::pg_catalog.name
				AND rel.relkind = 'r' AND rel.relpersistence = 'p' AND rel.relowner = ns.nspowner
				AND t.tgname = expected.trigger_name::pg_catalog.name AND t.tgtype = expected.trigger_type AND t.tgenabled = 'A'
				AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::pg_catalog.int2vector
				AND guard.proname = t.tgname AND guard.proowner = rel.relowner AND guard.pronargs = 0
				AND guard.prokind = 'f' AND guard.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype
				AND guard.prosecdef = expected.security_definer AND guard.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
				AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(guard.prosrc, 'UTF8')), 'hex') = expected.body_digest
			)
		)`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, contract.Login(), runtime, schema, function, bodyDigest).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errJobReadGrants
	}
	return databaseOID, loginOID, nil
}
