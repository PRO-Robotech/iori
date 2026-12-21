// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"strings"
)

const (
	// JobPlanKeyColumns are the ordered primary key on both Job plan tables.
	JobPlanKeyColumns = `installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
	controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key`
	// JobPlanValueColumns are the plan columns set by the writer.
	JobPlanValueColumns = `definition_digest, snapshot_digest, change_digest, image_digest, manifest_digest,
	cluster_id, namespace_uid, job_name, pod_template, delivery_profile`
	// JobMigrationApprovalValueColumns are the permit columns set by the writer.
	JobMigrationApprovalValueColumns = `definition_digest, decision_id, approval_digest, receipt, expires_at`

	// Hashes of pg_proc.prosrc for the always-enabled immutable guards.
	jobPlanGuardSHA256              = "4a718247d2fc9ac99c1428bc941cf26d006fe730a98a9fdf26c1e7e60b36a9d4"
	jobMigrationApprovalGuardSHA256 = "5da36e94e01b0ba8b368aed22073f527d2081e9b79cb6e6b9dec7d7f9a5e3004"
)

var (
	errJobPlanGrants                  = errors.New("Job plan schema or PostgreSQL permissions are unavailable")
	jobPlanKeyColumns                 = jobPlanColumnNames(JobPlanKeyColumns)
	jobPlanInsertColumns              = jobPlanColumnNames(JobPlanKeyColumns + ", " + JobPlanValueColumns)
	jobMigrationApprovalInsertColumns = jobPlanColumnNames(JobPlanKeyColumns + ", " + JobMigrationApprovalValueColumns)
)

func jobPlanColumnNames(columns string) []string {
	return strings.Fields(strings.ReplaceAll(columns, ",", ""))
}

// ObserveJobPlanGrants returns the database and installed Job plan login OIDs
// after verifying both journals in one catalog statement. The observer needs
// no privileges on the journal schema or its contents.
func ObserveJobPlanGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	return observeJobPlanGrants(ctx, q, ContractJobPlan.Login(), false)
}

// CheckJobPlanWriterGrants verifies the external owner's current writer
// session and its journals in a separately managed database.
func CheckJobPlanWriterGrants(ctx context.Context, q QueryRower) error {
	_, _, err := observeJobPlanGrants(ctx, q, "", true)
	return err
}

func observeJobPlanGrants(ctx context.Context, q QueryRower, installedLogin string, checkSession bool) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errJobPlanGrants
	}
	const query = `SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login ON login.rolname = CASE WHEN $1 THEN session_user ELSE $2::name END
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_job_plan_runtime'
	JOIN pg_catalog.pg_namespace AS schema ON schema.nspname = 'iori_job_plan'
	JOIN pg_catalog.pg_class AS plans ON plans.relnamespace = schema.oid AND plans.relname = 'approved_plans'
	JOIN pg_catalog.pg_class AS permits ON permits.relnamespace = schema.oid AND permits.relname = 'migration_approvals'
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = pg_catalog.current_database()
		AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('fsync') = 'on' AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND (NOT $1 OR (current_user = session_user
			AND pg_catalog.current_setting('session_replication_role') = 'origin'
			AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')))
		AND plans.relkind = 'r' AND plans.relpersistence = 'p' AND NOT plans.relrowsecurity
		AND permits.relkind = 'r' AND permits.relpersistence = 'p' AND NOT permits.relrowsecurity
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files',
					'pg_write_server_files', 'pg_execute_server_program', 'iori_runtime', 'iori_resolver', 'iori_owner',
					'iori_job_ledger_runtime', 'iori_workload_plan_runtime')
				OR role.oid IN (db.datdba, schema.nspowner, plans.relowner, permits.relowner)
				OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, plans.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_table_privilege(role.oid, permits.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, plans.oid, 'UPDATE')
				OR pg_catalog.has_any_column_privilege(role.oid, permits.oid, 'UPDATE')
				OR pg_catalog.has_column_privilege(role.oid, plans.oid, 'approved_at', 'INSERT')
				OR EXISTS (
					SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
					AND (code.proowner = role.oid OR pg_catalog.has_function_privilege(role.oid, code.oid, 'EXECUTE'))
				))
		)
		AND pg_catalog.has_table_privilege(login.oid, plans.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(login.oid, permits.oid, 'SELECT')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.unnest($4::text[]) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(login.oid, plans.oid, input.column_name, 'INSERT')
		)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.unnest($5::text[]) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(login.oid, permits.oid, input.column_name, 'INSERT')
		)
		AND (SELECT count(*) FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = plans.oid
			AND a.attnum > 0 AND NOT a.attisdropped) = pg_catalog.cardinality($4::text[]) + 1
		AND (SELECT count(*) FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = permits.oid
			AND a.attnum > 0 AND NOT a.attisdropped) = pg_catalog.cardinality($5::text[])
		AND EXISTS (
			SELECT FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
			WHERE c.conrelid = plans.oid AND c.contype = 'p' AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indpred IS NULL
			AND ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS a ON a.attrelid = plans.oid AND a.attnum = k.attnum
				ORDER BY k.position) = $3::text[]
		)
		AND (SELECT count(DISTINCT c.contype) FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
			WHERE c.conrelid = permits.oid AND c.contype IN ('p', 'u') AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indpred IS NULL
			AND ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS a ON a.attrelid = permits.oid AND a.attnum = k.attnum
				ORDER BY k.position) = CASE WHEN c.contype = 'p' THEN $3::text[] ELSE ARRAY['installation_id', 'decision_id'] END
		) = 2
		AND EXISTS (
			SELECT FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS code ON code.oid = t.tgfoid
			WHERE t.tgrelid = plans.oid AND t.tgname = 'guard_approval' AND t.tgenabled = 'A' AND t.tgtype = 31
			AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::int2vector AND NOT t.tgisinternal
			AND code.pronamespace = schema.oid AND code.proname = 'guard_approval' AND NOT code.prosecdef
			AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $6
		)
		AND (SELECT count(*) FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS code ON code.oid = t.tgfoid
			WHERE ((t.tgrelid = plans.oid AND t.tgtype = 7) OR (t.tgrelid = permits.oid AND t.tgtype = 31))
			AND t.tgname = 'guard_migration_approval' AND t.tgenabled = 'A'
			AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::int2vector AND NOT t.tgisinternal
			AND code.pronamespace = schema.oid AND code.proname = 'guard_migration_approval' AND NOT code.prosecdef
			AND code.provolatile = 'v' AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $7
		) = 2`
	var databaseOID, loginOID uint32
	err := q.QueryRow(ctx, query, checkSession, installedLogin, jobPlanKeyColumns, jobPlanInsertColumns,
		jobMigrationApprovalInsertColumns, jobPlanGuardSHA256, jobMigrationApprovalGuardSHA256).Scan(&databaseOID, &loginOID)
	if err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errJobPlanGrants
	}
	return databaseOID, loginOID, nil
}
