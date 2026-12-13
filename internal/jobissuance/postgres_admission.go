// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SHA-256 of pg_proc.prosrc for the always-enabled immutable receipt guard.
const receiptGuardSHA256 = "0e817c29ea4eaec81816205227cf2eb67c6d9ed31068c0cfea605b55bc6d71ba"

// SHA-256 of the only function the runtime login may execute in the schema.
const permitsSlotSHA256 = "0905b598360d2109882d27c99db28239ecae3d556c0ec0f754d5e0795f7b8bc3"
const writerSlotPolicy = "iori_job_issuance.permits_slot(installation_id, account_id, project_id, application_id, environment_id, component_id)"

const receiptSearchPath = "pg_catalog, pg_temp"

// A privileged login can change both SQL role names after authentication.
// Compare them to the configured wire identity before consulting the schema.
func confirmPrimaryLogin(ctx context.Context, conn *pgconn.PgConn, login string) error {
	const query = `SELECT session_user, current_user, pg_catalog.pg_is_in_recovery()`
	results, err := conn.Exec(ctx, query).ReadAll()
	if err != nil || len(results) != 1 || len(results[0].Rows) != 1 {
		return ErrUnavailable
	}
	row := results[0].Rows[0]
	if len(row) != 3 || string(row[0]) != login || string(row[1]) != login || string(row[2]) != "f" {
		return ErrUnavailable
	}
	return nil
}

func admitPostgres(ctx context.Context, conn *pgx.Conn, slot Slot) error {
	if err := confirmPrimaryLogin(ctx, conn.PgConn(), conn.Config().User); err != nil {
		return err
	}
	const query = `SELECT current_user = session_user AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_auth_members AS edge
			WHERE edge.member IN (login.oid, runtime.oid)
			AND (edge.member <> login.oid OR edge.roleid <> runtime.oid OR edge.admin_option)
		)
		AND receipts.relkind = 'r' AND receipts.relpersistence = 'p' AND receipts.relrowsecurity AND receipts.relforcerowsecurity
		AND slots.relkind = 'r' AND slots.relpersistence = 'p' AND NOT slots.relrowsecurity
		AND receipts.relowner = schema.nspowner AND slots.relowner = schema.nspowner
		AND EXISTS (
			SELECT FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
			WHERE c.conrelid = slots.oid AND c.contype = 'p' AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive
			AND pg_catalog.pg_get_constraintdef(c.oid) = 'PRIMARY KEY (writer_role)'
		)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits AS i
			WHERE i.inhrelid IN (slots.oid, receipts.oid) OR i.inhparent IN (slots.oid, receipts.oid))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_rewrite AS r WHERE r.ev_class IN (slots.oid, receipts.oid))
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(slots.relacl) AS acl WHERE acl.grantee <> slots.relowner)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_attribute AS a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) AS acl
			WHERE a.attrelid = slots.oid AND a.attnum > 0 AND NOT a.attisdropped AND acl.grantee <> slots.relowner
		)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE role.oid IN (login.oid, runtime.oid)
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname ~ '^pg_'
				OR role.rolname IN ('iori_runtime', 'iori_resolver', 'iori_owner', 'iori_job_ledger_runtime',
					'iori_job_plan_runtime', 'iori_workload_plan_runtime', 'iori_workload_fence_runtime',
					'iori_workload_readback_runtime', 'iori_placement_runtime', 'iori_route_runtime',
					'iori_vault_route_runtime', 'iori_vault_projection_runtime')
				OR role.oid IN (database.datdba, schema.nspowner, receipts.relowner)
				OR pg_catalog.has_database_privilege(role.oid, database.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, receipts.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, receipts.oid, 'UPDATE, REFERENCES')
				OR pg_catalog.has_table_privilege(role.oid, slots.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(role.oid, slots.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
				OR pg_catalog.has_column_privilege(role.oid, receipts.oid, 'recorded_at', 'INSERT')
				OR EXISTS (
					SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
					AND (code.proowner = role.oid OR (code.oid <> permission.oid
							AND pg_catalog.has_function_privilege(role.oid, code.oid, 'EXECUTE')))
				))
		)
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_table_privilege(session_user, receipts.oid, 'SELECT')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.unnest($1::text[]) AS input(column_name)
			WHERE NOT pg_catalog.has_column_privilege(session_user, receipts.oid, input.column_name, 'INSERT')
		)
		AND (SELECT count(*) FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = receipts.oid
			AND a.attnum > 0 AND NOT a.attisdropped) = pg_catalog.cardinality($1::text[]) + 2
		AND (SELECT count(*) FROM pg_catalog.pg_index AS i WHERE i.indrelid = receipts.oid AND i.indisunique) = 1
		AND EXISTS (
			SELECT FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
			WHERE c.conrelid = receipts.oid AND c.contype = 'p' AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indpred IS NULL
			AND ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS a ON a.attrelid = receipts.oid AND a.attnum = k.attnum
				ORDER BY k.position) = ARRAY['installation_id', 'account_id', 'project_id', 'application_id',
					'environment_id', 'component_id', 'attempt_id']
		)
		AND (SELECT count(*) FROM pg_catalog.pg_trigger AS t WHERE t.tgrelid = receipts.oid) = 1
		AND EXISTS (
			SELECT FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS code ON code.oid = t.tgfoid
			WHERE t.tgrelid = receipts.oid AND t.tgname = 'guard_receipt' AND t.tgenabled = 'A' AND t.tgtype = 31
			AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::int2vector AND NOT t.tgisinternal
			AND code.pronamespace = schema.oid AND code.proname = 'guard_receipt'
			AND code.proowner = schema.nspowner AND NOT code.prosecdef
			AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $2
		)
		AND (SELECT count(*) FROM pg_catalog.pg_policy AS p WHERE p.polrelid = receipts.oid) = 1
		AND EXISTS (
			SELECT FROM pg_catalog.pg_policy AS p
			WHERE p.polrelid = receipts.oid AND p.polname = 'writer_slot' AND p.polcmd = '*' AND p.polpermissive
			AND p.polroles = ARRAY[runtime.oid] AND pg_catalog.pg_get_expr(p.polqual, receipts.oid) = $4
			AND pg_catalog.pg_get_expr(p.polwithcheck, receipts.oid) = $4
		)
		AND permission.proowner = schema.nspowner AND permission.prosecdef AND permission.provolatile = 's'
		AND NOT permission.proretset AND permission.prorettype = 'pg_catalog.bool'::pg_catalog.regtype
		AND permission.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND permission_language.lanname = 'sql'
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(permission.prosrc, 'UTF8')), 'hex') = $3
		AND pg_catalog.has_function_privilege(session_user, permission.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('row_security') = 'on'
		AND pg_catalog.current_setting('fsync') = 'on' AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_database AS database
	CROSS JOIN pg_catalog.pg_class AS receipts
	JOIN pg_catalog.pg_namespace AS schema ON schema.oid = receipts.relnamespace
	JOIN pg_catalog.pg_class AS slots ON slots.relnamespace = schema.oid AND slots.relname = 'writer_slots'
	JOIN pg_catalog.pg_proc AS permission ON permission.oid = pg_catalog.to_regprocedure(
		'iori_job_issuance.permits_slot(text,text,text,text,text,text)')
	JOIN pg_catalog.pg_language AS permission_language ON permission_language.oid = permission.prolang
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_job_issuance_runtime'
		AND database.datname = pg_catalog.current_database() AND schema.nspname = 'iori_job_issuance' AND receipts.relname = 'receipts'`
	columns := strings.Fields(strings.ReplaceAll(receiptColumns, ",", ""))
	var allowed bool
	if err := conn.QueryRow(ctx, query, columns, receiptGuardSHA256, permitsSlotSHA256, writerSlotPolicy).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	const verifySlot = `SELECT iori_job_issuance.permits_slot($1, $2, $3, $4, $5, $6)`
	err := conn.QueryRow(ctx, verifySlot, slot.InstallationID, slot.AccountID, slot.ProjectID,
		slot.ApplicationID, slot.EnvironmentID, slot.ComponentID).Scan(&allowed)
	if err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}
