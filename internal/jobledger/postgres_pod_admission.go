// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// OpenPodAdmissionPostgres admits each session to both the base Job ledger
// and the protected Pod admission contract before enabling its operations.
func OpenPodAdmissionPostgres(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*Postgres, error) {
	if config == nil || authority == nil {
		return nil, ErrUnavailable
	}
	config = config.Copy()
	afterConnect := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if afterConnect != nil {
			if err := afterConnect(ctx, conn); err != nil {
				return err
			}
		}
		return checkPostgresPodAdmission(ctx, conn)
	}
	journal, err := OpenPostgres(ctx, config, authority)
	if err != nil {
		return nil, err
	}
	journal.podAdmissionVerified = true
	return journal, nil
}

func checkPostgresPodAdmission(ctx context.Context, conn *pgx.Conn) error {
	// SHA-256 of the installed prosrc from the Pod admission and base WAL
	// contracts. Checking the function names alone would accept stub guards.
	const activationGuard = "8303f033613bc1af35c616ed0e7d2b824d87a7dcb6e03daa924b8f392ee611c8"
	const preregistrationGuard = "cc9d725374774e086c62eaa24f0ded0ac21f175260c6f300e02beda4b5cc11df"
	const closeGuard = "4f4c6635e964fdc2bc0fbb9c964bb4bb86623f8353001cc1591fbf357db31c3f"
	const attemptGuard = "1199b0e43ef2e6fe9fe5148f634d824124d7099c26e4d1131265e0a080394622"
	const durableGuard = "761c5801c8bfbb50bc496641848a1013d9b33b44ecb1e5665584d7d3255ae3cb"
	const query = `WITH schema AS (
		SELECT oid, nspowner FROM pg_catalog.pg_namespace WHERE nspname = 'iori_job_ledger'
	), expected_relations(name, insertable, writable) AS (VALUES
		('pod_admission_activations', false, NULL::text), ('pod_admission_lifetimes', false, 'closed_at'),
		('pod_attempts', true, NULL)
	), relations AS (
		SELECT rel.oid, rel.relname::text AS name, rel.relowner, want.insertable, want.writable
		FROM pg_catalog.pg_class AS rel JOIN schema ON schema.oid = rel.relnamespace
		JOIN expected_relations AS want ON want.name = rel.relname
		WHERE rel.relkind = 'r' AND rel.relpersistence = 'p' AND NOT rel.relrowsecurity
		AND NOT rel.relforcerowsecurity AND rel.relowner = schema.nspowner
	), guarded_relations AS (
		SELECT oid, name FROM relations
		UNION ALL SELECT rel.oid, rel.relname::text FROM pg_catalog.pg_class AS rel JOIN schema ON schema.oid = rel.relnamespace
		WHERE rel.relname = 'runs' AND rel.relowner = schema.nspowner
	), column_groups(relation, datatype, required, default_expr, names) AS (VALUES
		('pod_admission_activations', 'text'::regtype, true, '', ARRAY['installation_id','cluster_id',
			'object_namespace','namespace_uid','profile_digest','creator_name','creator_uid']),
		('pod_admission_lifetimes', 'text'::regtype, true, '', ARRAY['installation_id','environment_id','component_id','run_key']),
		('pod_attempts', 'text'::regtype, true, '', ARRAY['installation_id','environment_id','component_id','run_key',
			'pod_name','shape_digest','creator_name','creator_uid']),
		('pod_admission_activations', 'uuid'::regtype, true, '', ARRAY['activation_id']),
		('pod_admission_lifetimes', 'uuid'::regtype, true, '', ARRAY['activation_id']),
		('pod_attempts', 'uuid'::regtype, true, '', ARRAY['activation_id','job_uid','pod_uid','admission_uid']),
		('pod_attempts', 'integer'::regtype, true, '', ARRAY['attempt_number']),
		('pod_admission_activations', 'timestamptz'::regtype, true, 'clock_timestamp()', ARRAY['activated_at']),
		('pod_admission_lifetimes', 'timestamptz'::regtype, true, 'clock_timestamp()', ARRAY['preregistered_at']),
		('pod_admission_activations', 'timestamptz'::regtype, false, '', ARRAY['retired_at']),
		('pod_admission_lifetimes', 'timestamptz'::regtype, false, '', ARRAY['closed_at'])
	), expected_columns AS (
		SELECT g.relation, column_name, g.datatype, g.required, g.default_expr,
			CASE WHEN g.datatype = 'text'::regtype THEN 'pg_catalog."C"'::regcollation::oid ELSE 0::oid END AS collation
		FROM column_groups AS g CROSS JOIN LATERAL pg_catalog.unnest(g.names) AS columns(column_name)
	), actual_columns AS (
		SELECT rel.name, attr.attname::text, attr.atttypid::regtype, attr.attnotnull,
			coalesce(pg_catalog.pg_get_expr(def.adbin, def.adrelid), ''), attr.attcollation
		FROM relations AS rel JOIN pg_catalog.pg_attribute AS attr ON attr.attrelid = rel.oid
		LEFT JOIN pg_catalog.pg_attrdef AS def ON (def.adrelid, def.adnum) = (attr.attrelid, attr.attnum)
		WHERE attr.attnum > 0 AND NOT attr.attisdropped AND attr.atttypmod = -1 AND attr.attidentity = '' AND attr.attgenerated = ''
	), expected_indexes(relation, is_primary, keys, predicate) AS (VALUES
		('pod_admission_activations', true, ARRAY['activation_id'], NULL::text),
		('pod_admission_activations', false, ARRAY['installation_id','cluster_id','namespace_uid'], 'retired_at IS NULL'),
		('pod_admission_lifetimes', true, ARRAY['installation_id','environment_id','component_id','run_key'], NULL),
		('pod_attempts', true, ARRAY['installation_id','environment_id','component_id','run_key','pod_uid'], NULL),
		('pod_attempts', false, ARRAY['installation_id','environment_id','component_id','run_key','attempt_number'], NULL),
		('pod_attempts', false, ARRAY['activation_id','pod_uid'], NULL),
		('pod_attempts', false, ARRAY['activation_id','admission_uid'], NULL)
	), actual_indexes AS (
		SELECT rel.name, idx.indisprimary, ARRAY(
			SELECT attr.attname::text FROM pg_catalog.unnest(idx.indkey::smallint[]) WITH ORDINALITY AS k(attnum, position)
			JOIN pg_catalog.pg_attribute AS attr ON attr.attrelid = rel.oid AND attr.attnum = k.attnum ORDER BY k.position
		), pg_catalog.btrim(pg_catalog.pg_get_expr(idx.indpred, rel.oid), '()')
		FROM relations AS rel JOIN pg_catalog.pg_index AS idx ON idx.indrelid = rel.oid
		WHERE idx.indisunique AND idx.indisvalid AND idx.indisready AND idx.indislive AND idx.indimmediate
		AND idx.indnatts = idx.indnkeyatts AND idx.indexprs IS NULL
	), expected_links(source, destination, keys) AS (VALUES
		('pod_admission_lifetimes', 'pod_admission_activations', ARRAY['activation_id']),
		('pod_admission_lifetimes', 'runs', ARRAY['installation_id','environment_id','component_id','run_key']),
		('pod_attempts', 'pod_admission_activations', ARRAY['activation_id']),
		('pod_attempts', 'pod_admission_lifetimes', ARRAY['installation_id','environment_id','component_id','run_key'])
	), actual_links AS (
		SELECT src.name, dst.name,
			ARRAY(SELECT col.attname::text FROM pg_catalog.unnest(link.conkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS col ON col.attrelid = src.oid AND col.attnum = k.attnum ORDER BY k.position) AS source_keys,
			ARRAY(SELECT col.attname::text FROM pg_catalog.unnest(link.confkey) WITH ORDINALITY AS k(attnum, position)
				JOIN pg_catalog.pg_attribute AS col ON col.attrelid = dst.oid AND col.attnum = k.attnum ORDER BY k.position) AS destination_keys
		FROM pg_catalog.pg_constraint AS link JOIN relations AS src ON src.oid = link.conrelid
		JOIN guarded_relations AS dst ON dst.oid = link.confrelid
		WHERE link.contype = 'f' AND link.convalidated AND link.conenforced AND NOT link.condeferrable
		AND link.confupdtype = 'a' AND link.confdeltype = 'a' AND link.confmatchtype = 's'
		AND (SELECT count(*) = 4 FROM pg_catalog.pg_trigger AS guard
			WHERE guard.tgconstraint = link.oid AND guard.tgisinternal AND guard.tgenabled IN ('O', 'A'))
	), expected_guards(relation, name, events, definer, body_hash) AS (VALUES
		('pod_admission_activations', 'guard_pod_admission_activation', 31, false, $1::text),
		('runs', 'preregister_pod_admission', 5, true, $2::text),
		('pod_admission_lifetimes', 'close_pod_admission_lifetime', 19, true, $3::text),
		('pod_attempts', 'guard_pod_attempt', 7, true, $4::text)
	), durable_functions AS (
		SELECT fn.* FROM pg_catalog.pg_proc AS fn JOIN schema ON schema.oid = fn.pronamespace
		JOIN pg_catalog.pg_language AS lang ON lang.oid = fn.prolang
		WHERE fn.proowner = schema.nspowner AND lang.lanname = 'plpgsql' AND fn.prokind = 'f'
		AND fn.pronargs = 0 AND NOT fn.proretset AND NOT fn.proisstrict AND fn.provolatile = 'v'
		AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	), reachable AS (
		SELECT * FROM pg_catalog.pg_roles WHERE pg_catalog.pg_has_role(session_user, oid, 'MEMBER')
	)
	SELECT current_user = session_user AND session_user = $6::name AND login.rolcanlogin
	AND pg_catalog.current_setting('search_path') = 'pg_catalog, pg_temp'
	AND (SELECT count(*) = 3 FROM relations) AND (SELECT count(*) = 4 FROM guarded_relations)
	AND NOT EXISTS (SELECT * FROM expected_columns EXCEPT SELECT * FROM actual_columns)
	AND NOT EXISTS (SELECT * FROM actual_columns EXCEPT SELECT * FROM expected_columns)
	AND (SELECT count(*) FROM expected_columns) = (
		SELECT count(*) FROM relations AS rel JOIN pg_catalog.pg_attribute AS attr ON attr.attrelid = rel.oid
		WHERE attr.attnum > 0 AND NOT attr.attisdropped)
	AND NOT EXISTS (SELECT * FROM expected_indexes EXCEPT SELECT * FROM actual_indexes)
	AND NOT EXISTS (SELECT * FROM actual_indexes EXCEPT SELECT * FROM expected_indexes)
	AND NOT EXISTS (SELECT source, destination, keys, keys FROM expected_links EXCEPT SELECT * FROM actual_links)
	AND NOT EXISTS (
		SELECT FROM relations AS rel JOIN pg_catalog.pg_constraint AS con ON con.conrelid = rel.oid
		WHERE NOT con.convalidated OR NOT con.conenforced
	)
	AND EXISTS (
		SELECT FROM relations AS rel JOIN pg_catalog.pg_constraint AS con ON con.conrelid = rel.oid
		WHERE rel.name = 'pod_admission_activations' AND con.conname = 'pod_admission_pinned_creator_uid' AND con.contype = 'c'
		AND pg_catalog.btrim(pg_catalog.pg_get_expr(con.conbin, rel.oid), '()') =
			'creator_uid ~ ''^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$''::text'
	)
	AND EXISTS (
		SELECT FROM relations AS rel JOIN pg_catalog.pg_constraint AS con ON con.conrelid = rel.oid
		WHERE rel.name = 'pod_attempts' AND con.conname = 'pod_attempt_number_bounds' AND con.contype = 'c'
		AND pg_catalog.regexp_replace(pg_catalog.pg_get_expr(con.conbin, rel.oid), '[()[:space:]]', '', 'g') =
			'attempt_number>=1ANDattempt_number<=' || $7::integer::text
	)
	AND NOT EXISTS (
		SELECT FROM guarded_relations AS rel JOIN pg_catalog.pg_inherits AS i ON rel.oid IN (i.inhrelid, i.inhparent)
	)
	AND NOT EXISTS (
		SELECT FROM guarded_relations AS rel JOIN pg_catalog.pg_rewrite AS rewrite ON rewrite.ev_class = rel.oid
	)
	AND EXISTS (
		SELECT FROM durable_functions AS fn WHERE fn.proname = 'require_durable_write' AND NOT fn.prosecdef
		AND fn.prorettype = 'void'::regtype
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = $5
	)
	AND NOT EXISTS (
		SELECT FROM expected_guards AS want
		WHERE NOT EXISTS (
			SELECT FROM guarded_relations AS rel JOIN pg_catalog.pg_trigger AS guard ON guard.tgrelid = rel.oid
			JOIN durable_functions AS fn ON fn.oid = guard.tgfoid
			WHERE rel.name = want.relation AND guard.tgname = want.name AND guard.tgenabled = 'A'
			AND guard.tgtype = want.events AND NOT guard.tgisinternal AND guard.tgconstraint = 0 AND guard.tgnargs = 0
			AND guard.tgqual IS NULL AND guard.tgattr = ''::int2vector
			AND fn.proname = want.name AND fn.prorettype = 'trigger'::regtype AND fn.prosecdef = want.definer
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = want.body_hash
			AND NOT EXISTS (SELECT FROM reachable WHERE pg_catalog.has_function_privilege(reachable.oid, fn.oid, 'EXECUTE'))
		)
	)
	AND (SELECT count(*) = 6 FROM guarded_relations AS rel JOIN pg_catalog.pg_trigger AS guard ON guard.tgrelid = rel.oid
		WHERE NOT guard.tgisinternal)
	AND NOT EXISTS (
		SELECT FROM relations AS rel WHERE NOT pg_catalog.has_table_privilege(login.oid, rel.oid, 'SELECT')
		OR EXISTS (
			SELECT FROM pg_catalog.pg_attribute AS attr WHERE attr.attrelid = rel.oid AND attr.attnum > 0 AND NOT attr.attisdropped
			AND (pg_catalog.has_column_privilege(login.oid, rel.oid, attr.attnum, 'INSERT') <>
					(rel.insertable AND attr.attname <> 'attempt_number')
				OR pg_catalog.has_column_privilege(login.oid, rel.oid, attr.attnum, 'UPDATE') <>
					coalesce(attr.attname::text = rel.writable, false))
		)
	)
	AND NOT EXISTS (
		SELECT FROM reachable AS role WHERE role.oid = schema.nspowner OR role.rolsuper OR role.rolbypassrls
		OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
		OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
		OR pg_catalog.has_parameter_privilege(role.oid, 'session_replication_role', 'SET')
		OR EXISTS (
			SELECT FROM pg_catalog.pg_proc AS fn WHERE fn.pronamespace = schema.oid AND fn.prosecdef
			AND pg_catalog.has_function_privilege(role.oid, fn.oid, 'EXECUTE')
		)
		OR EXISTS (
			SELECT FROM relations AS rel
			WHERE pg_catalog.has_table_privilege(role.oid, rel.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN, REFERENCES')
			OR (NOT rel.insertable AND pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'INSERT'))
			OR EXISTS (
				SELECT FROM pg_catalog.pg_attribute AS attr WHERE attr.attrelid = rel.oid AND attr.attnum > 0 AND NOT attr.attisdropped
				AND ((attr.attname::text IS DISTINCT FROM rel.writable
					AND pg_catalog.has_column_privilege(role.oid, rel.oid, attr.attnum, 'UPDATE'))
					OR (attr.attname = 'attempt_number' AND pg_catalog.has_column_privilege(role.oid, rel.oid, attr.attnum, 'INSERT'))
					OR pg_catalog.has_column_privilege(role.oid, rel.oid, attr.attnum, 'REFERENCES'))
			)
		)
	)
	FROM schema JOIN pg_catalog.pg_roles AS login ON login.rolname = session_user`
	var allowed bool
	if err := conn.QueryRow(ctx, query, activationGuard, preregistrationGuard, closeGuard, attemptGuard, durableGuard,
		conn.Config().User, maxPostgresPodAttempts).Scan(&allowed); err != nil {
		return fmt.Errorf("%w: check Pod admission PostgreSQL contract: %w", ErrUnavailable, err)
	}
	if !allowed {
		return fmt.Errorf("%w: Pod admission PostgreSQL privileges or layout differ from the runtime contract", ErrUnavailable)
	}
	return nil
}
