// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errWorkloadPlanGrants = errors.New("workload plan schema or PostgreSQL permissions are unavailable")

// ObserveWorkloadPlanGrants verifies the installed writer's append-only
// privileges on both journals. The controller needs no access to their rows.
func ObserveWorkloadPlanGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errWorkloadPlanGrants
	}
	const query = `SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login ON login.rolname = $1
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_workload_plan_runtime'
	JOIN pg_catalog.pg_namespace AS schema ON schema.nspname = 'iori_workload_plan'
	JOIN pg_catalog.pg_class AS plans ON plans.relnamespace = schema.oid AND plans.relname = 'approved_plans'
	JOIN pg_catalog.pg_class AS receipts ON receipts.relnamespace = schema.oid AND receipts.relname = 'deployment_pod_admissions'
	WHERE db.datname = pg_catalog.current_database()
		AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(login.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('fsync') = 'on' AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND plans.relkind = 'r' AND plans.relpersistence = 'p' AND NOT plans.relrowsecurity
		AND receipts.relkind = 'r' AND receipts.relpersistence = 'p' AND NOT receipts.relrowsecurity
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program',
					'iori_runtime', 'iori_resolver', 'iori_owner', 'iori_job_ledger_runtime', 'iori_job_plan_runtime')
				OR role.oid IN (db.datdba, schema.nspowner, plans.relowner, receipts.relowner)
				OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE, USAGE WITH GRANT OPTION')
				OR pg_catalog.has_table_privilege(role.oid, plans.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_table_privilege(role.oid, receipts.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, plans.oid, 'UPDATE, REFERENCES, INSERT WITH GRANT OPTION, SELECT WITH GRANT OPTION')
				OR pg_catalog.has_any_column_privilege(role.oid, receipts.oid, 'UPDATE, REFERENCES, INSERT WITH GRANT OPTION, SELECT WITH GRANT OPTION')
				OR pg_catalog.has_column_privilege(role.oid, plans.oid, 'approved_at', 'INSERT'))
		)
		AND pg_catalog.has_table_privilege(login.oid, plans.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(login.oid, receipts.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(login.oid, receipts.oid, 'INSERT')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.unnest(ARRAY['installation_id', 'account_id', 'project_id',
				'application_id', 'environment_id', 'assignment_generation', 'spec_revision',
				'protected_targets_digest', 'target_id', 'component_id', 'profile_id', 'data']) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(login.oid, plans.oid, input.column_name, 'INSERT')
		)`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, ContractWorkloadPlan.Login()).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errWorkloadPlanGrants
	}
	return databaseOID, loginOID, nil
}
