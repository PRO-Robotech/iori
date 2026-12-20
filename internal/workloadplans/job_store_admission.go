// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jobledger"
)

// Hash of pg_proc.prosrc for the installed always-enabled approval guard.
const jobPlanGuardSHA256 = "4a718247d2fc9ac99c1428bc941cf26d006fe730a98a9fdf26c1e7e60b36a9d4"

func checkJobPlanAdmission(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT current_user = session_user AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE')
		AND plans.relkind = 'r' AND plans.relpersistence = 'p' AND NOT plans.relrowsecurity
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files',
					'pg_write_server_files', 'pg_execute_server_program', 'iori_runtime', 'iori_resolver', 'iori_owner',
					'iori_job_ledger_runtime', 'iori_workload_plan_runtime')
				OR role.oid IN (database.datdba, schema.nspowner, plans.relowner)
				OR pg_catalog.has_database_privilege(role.oid, database.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, plans.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, plans.oid, 'UPDATE')
				OR pg_catalog.has_column_privilege(role.oid, plans.oid, 'approved_at', 'INSERT')
				OR EXISTS (
					SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
					AND (code.proowner = role.oid OR pg_catalog.has_function_privilege(role.oid, code.oid, 'EXECUTE'))
				))
		)
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_table_privilege(session_user, plans.oid, 'SELECT')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.unnest($2::text[]) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(session_user, plans.oid, input.column_name, 'INSERT')
		)
		AND (SELECT count(*) FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = plans.oid
			AND a.attnum > 0 AND NOT a.attisdropped) = pg_catalog.cardinality($2::text[]) + 1
		AND EXISTS (
			SELECT FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
			WHERE c.conrelid = plans.oid AND c.contype = 'p' AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indpred IS NULL
			AND ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS a ON a.attrelid = plans.oid AND a.attnum = k.attnum
				ORDER BY k.position) = $1::text[]
		)
		AND EXISTS (
			SELECT FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS code ON code.oid = t.tgfoid
			WHERE t.tgrelid = plans.oid AND t.tgname = 'guard_approval' AND t.tgenabled = 'A' AND t.tgtype = 31
			AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::int2vector AND NOT t.tgisinternal
			AND code.pronamespace = schema.oid AND code.proname = 'guard_approval' AND NOT code.prosecdef
			AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $3
		)
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on' AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_database AS database
	CROSS JOIN pg_catalog.pg_class AS plans
	JOIN pg_catalog.pg_namespace AS schema ON schema.oid = plans.relnamespace
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_job_plan_runtime'
		AND database.datname = pg_catalog.current_database() AND schema.nspname = 'iori_job_plan' AND plans.relname = 'approved_plans'`
	keyColumns := strings.Fields(strings.ReplaceAll(jobPlanKey, ",", ""))
	insertColumns := strings.Fields(strings.ReplaceAll(jobPlanKey+", "+jobPlanValues, ",", ""))
	var allowed bool
	if err := conn.QueryRow(ctx, query, keyColumns, insertColumns, jobPlanGuardSHA256).Scan(&allowed); err != nil || !allowed {
		return jobledger.ErrUnavailable
	}
	return checkJobMigrationApprovalAdmission(ctx, conn, keyColumns)
}

const jobMigrationApprovalGuardSHA256 = "5da36e94e01b0ba8b368aed22073f527d2081e9b79cb6e6b9dec7d7f9a5e3004"

func checkJobMigrationApprovalAdmission(ctx context.Context, conn *pgx.Conn, keyColumns []string) error {
	const query = `SELECT permits.relkind = 'r' AND permits.relpersistence = 'p' AND NOT permits.relrowsecurity
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.oid = permits.relowner
				OR pg_catalog.has_table_privilege(role.oid, permits.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, permits.oid, 'UPDATE'))
		)
		AND pg_catalog.has_table_privilege(session_user, permits.oid, 'SELECT')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.unnest($2::text[]) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(session_user, permits.oid, input.column_name, 'INSERT')
		)
		AND (SELECT count(*) FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = permits.oid
			AND a.attnum > 0 AND NOT a.attisdropped) = pg_catalog.cardinality($2::text[])
		AND (SELECT count(DISTINCT c.contype) FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
			WHERE c.conrelid = permits.oid AND c.contype IN ('p', 'u') AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indpred IS NULL
			AND ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS a ON a.attrelid = permits.oid AND a.attnum = k.attnum
				ORDER BY k.position) = CASE WHEN c.contype = 'p' THEN $1::text[] ELSE ARRAY['installation_id', 'decision_id'] END
		) = 2
		AND (SELECT count(*) FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS code ON code.oid = t.tgfoid
			WHERE ((t.tgrelid = plans.oid AND t.tgtype = 7) OR (t.tgrelid = permits.oid AND t.tgtype = 31))
			AND t.tgname = 'guard_migration_approval' AND t.tgenabled = 'A'
			AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::int2vector AND NOT t.tgisinternal
			AND code.pronamespace = schema.oid AND code.proname = 'guard_migration_approval' AND NOT code.prosecdef
			AND code.provolatile = 'v' AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $3
		) = 2
	FROM pg_catalog.pg_namespace AS schema
	JOIN pg_catalog.pg_class AS plans ON plans.relnamespace = schema.oid AND plans.relname = 'approved_plans'
	JOIN pg_catalog.pg_class AS permits ON permits.relnamespace = schema.oid AND permits.relname = 'migration_approvals'
	WHERE schema.nspname = 'iori_job_plan'`
	insertColumns := strings.Fields(strings.ReplaceAll(jobPlanKey+", "+jobMigrationApprovalValues, ",", ""))
	var allowed bool
	if err := conn.QueryRow(ctx, query, keyColumns, insertColumns, jobMigrationApprovalGuardSHA256).Scan(&allowed); err != nil || !allowed {
		return jobledger.ErrUnavailable
	}
	return nil
}
