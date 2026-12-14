// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// OpenPostgres admits restricted runtime sessions to the Job ledger primary.
func OpenPostgres(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*Postgres, error) {
	if config == nil || authority == nil {
		return nil, ErrUnavailable
	}
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return err
		}
		if validateConnect != nil {
			return validateConnect(ctx, conn)
		}
		return nil
	}
	afterConnect := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if afterConnect != nil {
			if err := afterConnect(ctx, conn); err != nil {
				return err
			}
		}
		return checkPostgresAdmission(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, store.WrapPostgresStartupError(ErrUnavailable, "configure Job ledger primary", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, store.WrapPostgresStartupError(ErrUnavailable, "connect to Job ledger primary", err)
	}
	return &Postgres{pool: pool, authority: authority}, nil
}

// Shutdown closes the PostgreSQL session pool.
func (s *Postgres) Shutdown() { s.pool.Close() }

// The installed triggers preserve the exact ticket, require durable terminal
// evidence and protect opening deadlines and policy admission.
const (
	postgresGateGuardSHA256     = "b8d700e02a82d2e2d86b1d8c16adace4f73aebe724a4f8d4f67ef6ed0b6fcfa1"
	postgresRunGuardSHA256      = "c7e6784a5af4d16c95c91b2caf7eb0f3a67525f53805cf75fbbfd10990937c03"
	postgresOutcomeGuardSHA256  = "860b1bfe840f2a191c7b5ad2b4f015eb72627e4f82620e69ab5ca751c00ca95d"
	postgresGateBaseGuardSHA256 = "873fc43659b0510cd18ef2e6aef9e20454444aca8f557168119aee10ee3e6535"
	postgresRunBaseGuardSHA256  = "62890b91e58c2f31bccc57f733618606af3ecc35f4864ba7ee03844510d9b8d4"
)

func checkPostgresAdmission(ctx context.Context, conn *pgx.Conn) error {
	const query = `WITH relations AS (
		SELECT c.oid, c.relname, c.relowner,
			CASE c.relname WHEN 'gates' THEN ARRAY['generation','revision','targets_digest','controller_id','is_open',
				'fence_ready_at','barrier_expires_at','barrier_digest','base_policy_generation',
				'trusted_policy_generation','trusted_policy_id','trusted_policy_revision','trusted_policy_digest','activation_bundle_digest']
			WHEN 'runs' THEN ARRAY['state','object_uid','fence_claimed','fence_dispatch_audit_id','fence_dispatch_generation',
				'fence_dispatch_revision','fence_dispatch_targets_digest','fence_dispatch_controller_id']
			ELSE ARRAY[]::text[] END AS writable
		FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = 'iori_job_ledger' AND c.relname IN ('gates', 'runs', 'outcomes')
		AND c.relkind = 'r' AND c.relpersistence = 'p' AND NOT c.relrowsecurity
	), expected_gate_columns(name, datatype, collation_id) AS (VALUES
		('fence_ready_at', 'timestamptz'::regtype, 0::oid),
		('barrier_expires_at', 'timestamptz'::regtype, 0::oid),
		('barrier_digest', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid)
	), expected_policy_columns(name, datatype, collation_id) AS (VALUES
		('base_policy_generation', 'bigint'::regtype, 0::oid),
		('trusted_policy_generation', 'bigint'::regtype, 0::oid),
		('trusted_policy_id', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid),
		('trusted_policy_revision', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid),
		('trusted_policy_digest', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid),
		('activation_bundle_digest', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid)
	), expected_admission_columns(relation, name, datatype, collation_id) AS (
		SELECT 'gates', name, datatype, collation_id FROM expected_gate_columns
		UNION ALL SELECT 'gates', name, datatype, collation_id FROM expected_policy_columns
		UNION ALL SELECT 'runs', name, datatype, collation_id FROM expected_policy_columns
		UNION ALL VALUES ('runs', 'trusted_manifest_digest', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid),
			('runs', 'trusted_usable_until', 'timestamptz'::regtype, 0::oid),
			('runs', 'fence_dispatch_audit_id', 'uuid'::regtype, 0::oid),
			('runs', 'fence_dispatch_generation', 'bigint'::regtype, 0::oid),
			('runs', 'fence_dispatch_revision', 'bigint'::regtype, 0::oid),
			('runs', 'fence_dispatch_targets_digest', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid),
			('runs', 'fence_dispatch_controller_id', 'text'::regtype, 'pg_catalog."C"'::regcollation::oid)
	), expected_triggers(relation, name, events, body_hash) AS (VALUES
		('gates', 'guard_gate', 23, $1::text),
		('runs', 'guard_run', 23, $2::text),
		('outcomes', 'guard_outcome', 31, $3::text),
		('gates', 'guard_gate_base_admission', 23, $4::text),
		('runs', 'guard_run_base_admission', 7, $5::text)
	), expected_outcome_columns(name, datatype, collation_id) AS (
		SELECT name, 'text'::regtype, 'pg_catalog."C"'::regcollation::oid FROM pg_catalog.unnest(ARRAY[
			'installation_id', 'environment_id', 'component_id', 'run_key', 'job_uid', 'state',
			'runtime_image_digest', 'execution_evidence_ref', 'outcome_ref'
		]) AS name
		UNION ALL VALUES ('completed_at', 'timestamptz'::regtype, 0::oid),
			('completed_at_submicrosecond', 'smallint'::regtype, 0::oid),
			('bindings', 'jsonb'::regtype, 0::oid), ('fence_dispatch_closed', 'boolean'::regtype, 0::oid)
	), actual_outcome_columns AS (
		SELECT a.attname::text AS name, a.atttypid::regtype AS datatype, a.attcollation AS collation_id
		FROM relations AS r JOIN pg_catalog.pg_attribute AS a ON a.attrelid = r.oid
		WHERE r.relname = 'outcomes' AND a.attnum > 0 AND NOT a.attisdropped AND a.attnotnull
		AND a.atttypmod = -1 AND NOT a.atthasdef AND a.attgenerated = ''
	), expected_keys(relation, key_type, columns) AS (VALUES
		('gates', 'p'::"char", ARRAY['installation_id','environment_id','target_id']),
		('runs', 'p', ARRAY['installation_id','environment_id','component_id','run_key']),
		('runs', 'u', ARRAY['cluster_id','namespace_uid','object_name']),
		('runs', 'u', ARRAY['fence_dispatch_audit_id']),
		('outcomes', 'p', ARRAY['installation_id','environment_id','component_id','run_key'])
	), actual_keys AS (
		SELECT r.relname::text, c.contype, ARRAY(
			SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
			JOIN pg_catalog.pg_attribute AS a ON a.attrelid = r.oid AND a.attnum = k.attnum ORDER BY k.position
		) AS columns
		FROM relations AS r JOIN pg_catalog.pg_constraint AS c ON c.conrelid = r.oid
		JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
		WHERE c.contype IN ('p', 'u') AND c.convalidated AND c.conenforced AND NOT c.condeferrable
		AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate AND i.indpred IS NULL
	)
	SELECT current_user = session_user AND login.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE') AND NOT runtime.rolcanlogin
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on' AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
		AND (SELECT count(*) = 3 FROM relations)
		AND NOT EXISTS (
			SELECT FROM relations AS r
			WHERE NOT pg_catalog.has_table_privilege(session_user, r.oid, 'SELECT')
			OR EXISTS (
				SELECT FROM pg_catalog.pg_attribute AS a
				WHERE a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
				AND (pg_catalog.has_column_privilege(session_user, r.oid, a.attnum, 'UPDATE') <> (a.attname = ANY(r.writable))
					OR pg_catalog.has_column_privilege(session_user, r.oid, a.attnum, 'INSERT') <>
						(r.relname = 'gates' OR a.attname <> ALL(r.writable)))
			)
		)
		AND NOT EXISTS (
			SELECT FROM expected_triggers AS e
			WHERE NOT EXISTS (
				SELECT FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid
				JOIN relations AS r ON r.oid = t.tgrelid
				WHERE r.relname = e.relation AND t.tgenabled = 'A' AND t.tgname = e.name
				AND t.tgtype = e.events AND t.tgqual IS NULL
				AND t.tgnargs = 0 AND t.tgattr = ''::int2vector AND NOT t.tgisinternal
				AND p.pronamespace = schema.oid AND p.proname = e.name
				AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex') = e.body_hash
			)
		)
		AND NOT EXISTS (
			SELECT relation, name, datatype, collation_id FROM expected_admission_columns EXCEPT
			SELECT r.relname::text, a.attname::text, a.atttypid::regtype, a.attcollation
			FROM relations AS r JOIN pg_catalog.pg_attribute AS a ON a.attrelid = r.oid
			WHERE a.attnum > 0 AND NOT a.attisdropped AND NOT a.attnotnull
			AND a.atttypmod = -1 AND NOT a.atthasdef AND a.attgenerated = ''
		)
		AND NOT EXISTS (
			SELECT name, datatype, collation_id FROM expected_outcome_columns EXCEPT SELECT * FROM actual_outcome_columns
		)
		AND EXISTS (
			SELECT FROM relations AS r JOIN pg_catalog.pg_constraint AS c ON c.conrelid = r.oid
			WHERE r.relname = 'gates' AND c.conname = 'gates_opening_evidence'
			AND c.contype = 'c' AND c.convalidated AND c.conenforced
		)
		AND NOT EXISTS (
			SELECT relation, key_type, columns FROM expected_keys EXCEPT SELECT * FROM actual_keys
		)
		AND EXISTS (
			SELECT FROM relations AS r JOIN pg_catalog.pg_constraint AS c ON c.conrelid = r.oid
			WHERE r.relname = 'outcomes' AND c.contype = 'f' AND c.convalidated AND c.conenforced AND NOT c.condeferrable
			AND pg_catalog.pg_get_constraintdef(c.oid) = 'FOREIGN KEY (installation_id, environment_id, component_id, run_key) ' ||
				'REFERENCES iori_job_ledger.runs(installation_id, environment_id, component_id, run_key)'
		)
		AND (
			SELECT count(*) = 8 FROM relations AS r JOIN pg_catalog.pg_constraint AS c ON c.conrelid = r.oid
			WHERE r.relname = 'outcomes' AND c.contype = 'c' AND c.convalidated AND c.conenforced
			AND c.conname IN ('outcomes_job_uid_check', 'outcomes_state_check', 'outcomes_runtime_image_digest_check',
				'outcomes_execution_evidence_ref_check', 'outcomes_outcome_ref_check', 'outcomes_completed_at_check',
				'outcomes_completed_at_submicrosecond_check', 'outcomes_bindings_check')
		)
		AND EXISTS (
			SELECT FROM relations AS r JOIN pg_catalog.pg_index AS i ON i.indrelid = r.oid
			WHERE r.relname = 'runs' AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
			AND pg_catalog.pg_get_indexdef(i.indexrelid) =
				'CREATE UNIQUE INDEX runs_one_reserved_owner ON iori_job_ledger.runs USING btree ' ||
				'(installation_id, environment_id, owner_id) WHERE (state = ''reserved''::text)'
		)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files',
					'pg_write_server_files', 'pg_execute_server_program')
				OR role.oid = schema.nspowner OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_database_privilege(role.oid, current_database(), 'CREATE')
				OR EXISTS (
					SELECT FROM relations AS r WHERE role.oid = r.relowner
					OR pg_catalog.has_table_privilege(role.oid, r.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
					OR EXISTS (
						SELECT FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
						AND ((a.attname <> ALL(r.writable) AND pg_catalog.has_column_privilege(role.oid, r.oid, a.attnum, 'UPDATE'))
							OR (r.relname = 'runs' AND a.attname = ANY(r.writable) AND pg_catalog.has_column_privilege(role.oid, r.oid, a.attnum, 'INSERT')))
					)
				)
			)
		)
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_roles AS runtime CROSS JOIN pg_catalog.pg_namespace AS schema
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_job_ledger_runtime' AND schema.nspname = 'iori_job_ledger'`
	var allowed bool
	if err := conn.QueryRow(ctx, query, postgresGateGuardSHA256, postgresRunGuardSHA256, postgresOutcomeGuardSHA256,
		postgresGateBaseGuardSHA256, postgresRunBaseGuardSHA256).Scan(&allowed); err != nil {
		return fmt.Errorf("%w: check Job ledger PostgreSQL admission: %w", ErrUnavailable, err)
	}
	if !allowed {
		return fmt.Errorf("%w: Job ledger PostgreSQL privileges or layout differ from the runtime contract", ErrUnavailable)
	}
	return nil
}
