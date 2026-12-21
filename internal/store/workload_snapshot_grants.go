// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errWorkloadSnapshotGrants = errors.New("workload snapshot schema or PostgreSQL permissions are unavailable")

// ObserveWorkloadSnapshotGrants returns the current database and dedicated
// workload snapshot login OIDs when the installed objects and ACLs match.
// The observer reads PostgreSQL catalogs and needs no access to the schema.
func ObserveWorkloadSnapshotGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errWorkloadSnapshotGrants
	}
	const query = `SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login ON login.rolname = 'iori_workload_readback'
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_workload_readback_runtime'
	JOIN pg_catalog.pg_namespace AS schema ON schema.nspname = 'iori_workload_readback'
	JOIN pg_catalog.pg_class AS snapshots ON snapshots.relnamespace = schema.oid AND snapshots.relname = 'snapshots'
	JOIN pg_catalog.pg_class AS retention ON retention.relnamespace = schema.oid AND retention.relname = 'retention'
	JOIN pg_catalog.pg_proc AS admission ON admission.pronamespace = schema.oid
		AND admission.proname = 'admit_snapshot' AND admission.prokind = 'f' AND admission.pronargs = 0
		AND admission.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AND NOT admission.prosecdef
		AND admission.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	JOIN pg_catalog.pg_trigger AS admission_trigger ON admission_trigger.tgrelid = snapshots.oid
		AND admission_trigger.tgname = 'admit_snapshot' AND admission_trigger.tgfoid = admission.oid
		-- pg_trigger.tgtype combines ROW (1), BEFORE (2), and INSERT (4).
		AND admission_trigger.tgenabled = 'A' AND admission_trigger.tgtype = 7
		AND NOT admission_trigger.tgisinternal AND NOT admission_trigger.tgdeferrable AND NOT admission_trigger.tginitdeferred
		AND admission_trigger.tgnargs = 0 AND admission_trigger.tgqual IS NULL
	JOIN pg_catalog.pg_proc AS cutoff ON cutoff.pronamespace = schema.oid
		AND cutoff.proname = 'available_since_ns' AND cutoff.prokind = 'f' AND cutoff.pronargs = 0
	JOIN pg_catalog.pg_proc AS validate ON validate.pronamespace = schema.oid
		AND validate.proname = 'valid_instance_set' AND validate.prokind = 'f' AND validate.pronargs = 2
		AND validate.proargtypes[0] = 'pg_catalog.text[]'::pg_catalog.regtype
		AND validate.proargtypes[1] = 'pg_catalog.bytea'::pg_catalog.regtype
	JOIN pg_catalog.pg_proc AS prune ON prune.pronamespace = schema.oid
		AND prune.proname = 'prune_expired_snapshots' AND prune.prokind = 'f' AND prune.pronargs = 1
		AND prune.proargtypes[0] = 'pg_catalog.int4'::pg_catalog.regtype
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = pg_catalog.current_database()
		AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS extra
			WHERE extra.oid NOT IN (login.oid,runtime.oid) AND pg_catalog.pg_has_role(login.oid,extra.oid,'MEMBER'))
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
		AND snapshots.relkind = 'r' AND snapshots.relpersistence = 'p' AND NOT snapshots.relrowsecurity
		AND retention.relkind = 'r' AND retention.relpersistence = 'p' AND NOT retention.relrowsecurity
		AND EXISTS (
			SELECT FROM pg_catalog.pg_constraint AS floor
			WHERE floor.conrelid = retention.oid AND floor.conname = 'retention_minimum_ns_check'
				AND floor.contype = 'c' AND floor.convalidated AND floor.conenforced
				AND pg_catalog.pg_get_expr(floor.conbin, floor.conrelid) = '(minimum_ns >= ''128000000000''::bigint)'
		)
		AND pg_catalog.has_table_privilege(login.oid, snapshots.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(login.oid, snapshots.oid, 'INSERT')
		AND pg_catalog.has_table_privilege(login.oid, retention.oid, 'SELECT')
		AND pg_catalog.has_function_privilege(login.oid, cutoff.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(login.oid, validate.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
				OR role.oid = db.datdba OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR role.oid IN (schema.nspowner, snapshots.relowner, retention.relowner,
					admission.proowner, cutoff.proowner, validate.proowner, prune.proowner)
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_function_privilege(role.oid, prune.oid, 'EXECUTE')
				OR pg_catalog.has_table_privilege(role.oid, snapshots.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, snapshots.oid, 'UPDATE')
				OR pg_catalog.has_table_privilege(role.oid, retention.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, retention.oid, 'INSERT, UPDATE'))
		)`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errWorkloadSnapshotGrants
	}
	return databaseOID, loginOID, nil
}
