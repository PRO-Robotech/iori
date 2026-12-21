// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errJobReceiptGrants = errors.New("native Job receipt schema or PostgreSQL permissions are unavailable")

// ObserveJobReceiptWriteGrants returns the database and dedicated writer login
// OIDs when the installed catalog permits only the native receipt write.
func ObserveJobReceiptWriteGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobReceiptGrants(ctx, q, ContractJobReceiptWrite, "iori_job_issuance_native_runtime",
		"record_native_receipt", "a6ab727f02eabc742ceaaab979aaff9fd97e9b314c65a7cef6fb3249194314a0", "v")
}

// ObserveJobReceiptReadGrants returns the database and dedicated reader login
// OIDs when the installed catalog permits only the native receipt readback.
func ObserveJobReceiptReadGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobReceiptGrants(ctx, q, ContractJobReceiptRead, "iori_job_issuance_native_reader",
		"confirm_native_receipt", "5c954c22303bfda092ac65a711d92f7fc0ad31046da72c77b394846b33d1a326", "s")
}

func observeJobReceiptGrants(ctx context.Context, q QueryRower, contract DatabaseContract, runtime, function, bodyDigest, volatility string) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errJobReceiptGrants
	}
	// The observer has no USAGE on the Job schemas. Resolve the installed
	// routines from catalog OIDs and argument types without a regprocedure lookup.
	const query = `WITH login AS (
		SELECT oid, rolcanlogin FROM pg_catalog.pg_roles WHERE rolname = $1::pg_catalog.name
	), members AS (
		SELECT role.oid, role.rolname, role.rolsuper, role.rolbypassrls, role.rolcreaterole, role.rolcreatedb, role.rolreplication
		FROM pg_catalog.pg_roles AS role CROSS JOIN login
		WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
	), job_schemas AS (
		SELECT oid, nspname, nspowner FROM pg_catalog.pg_namespace
		WHERE nspname IN ('iori_job_ledger', 'iori_job_plan', 'iori_job_issuance', 'iori_job_issuance_native')
	), argument_types AS (
		SELECT 'pg_catalog.bytea'::pg_catalog.regtype::pg_catalog.oid AS bytes_type,
			'pg_catalog.text'::pg_catalog.regtype::pg_catalog.oid AS text_type,
			'pg_catalog.uuid'::pg_catalog.regtype::pg_catalog.oid AS uuid_type
	)
	SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	CROSS JOIN login CROSS JOIN argument_types AS arg CROSS JOIN job_schemas AS schema
	JOIN pg_catalog.pg_class AS receipts ON receipts.relnamespace = schema.oid AND receipts.relname = 'receipts'
	JOIN pg_catalog.pg_proc AS authority ON authority.pronamespace = schema.oid AND authority.proname = $3::pg_catalog.name
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = $2::pg_catalog.name
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = pg_catalog.current_database() AND schema.nspname = 'iori_job_issuance_native'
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
		AND authority.proowner = schema.nspowner AND authority.prosecdef AND authority.prokind = 'f' AND authority.proretset
		AND ARRAY(SELECT pg_catalog.unnest(authority.proargtypes)) = CASE WHEN $3 = 'record_native_receipt'
			THEN ARRAY[arg.bytes_type]
			ELSE ARRAY[arg.text_type, arg.text_type, arg.text_type, arg.text_type, arg.text_type,
				arg.uuid_type, arg.text_type, arg.uuid_type, arg.uuid_type, arg.text_type] END
		AND authority.provolatile::pg_catalog.text = $5 AND authority.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(authority.prosrc, 'UTF8')), 'hex') = $4
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS other JOIN job_schemas AS ns ON ns.oid = other.pronamespace
			WHERE other.oid <> authority.oid AND pg_catalog.has_function_privilege(login.oid, other.oid, 'EXECUTE'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN job_schemas AS ns ON ns.oid = rel.relnamespace
			WHERE rel.relkind IN ('r', 'p', 'v', 'm', 'f') AND (pg_catalog.has_table_privilege(login.oid, rel.oid,
				'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(login.oid, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
		AND receipts.relkind = 'r' AND receipts.relpersistence = 'p' AND receipts.relowner = schema.nspowner
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_rewrite AS r WHERE r.ev_class = receipts.oid)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits AS part WHERE receipts.oid IN (part.inhrelid, part.inhparent))
		AND (SELECT count(*) FROM pg_catalog.pg_trigger AS t WHERE t.tgrelid = receipts.oid) = 1
		AND EXISTS (SELECT FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS guard ON guard.oid = t.tgfoid
			JOIN job_schemas AS guard_schema ON guard_schema.oid = guard.pronamespace
			WHERE t.tgrelid = receipts.oid AND t.tgname = 'guard_receipt' AND t.tgenabled = 'A' AND t.tgtype = 31
			AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::pg_catalog.int2vector
			AND guard_schema.nspname = 'iori_job_issuance' AND guard.proname = 'guard_receipt' AND guard.pronargs = 0
			AND guard.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AND NOT guard.prosecdef
			AND guard.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(guard.prosrc, 'UTF8')), 'hex') =
				'0e817c29ea4eaec81816205227cf2eb67c6d9ed31068c0cfea605b55bc6d71ba')`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, contract.Login(), runtime, function, bodyDigest, volatility).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errJobReceiptGrants
	}
	return databaseOID, loginOID, nil
}
