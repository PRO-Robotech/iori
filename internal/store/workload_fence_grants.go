// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
)

var errFenceReaderGrants = errors.New("workload fence reader schema or PostgreSQL permissions are unavailable")

// ObserveFenceReaderGrants returns the OIDs of the current database and the
// dedicated fence reader login when its privileges and journal layout match
// the read contract. The controller only needs access to PostgreSQL catalogs.
func ObserveFenceReaderGrants(ctx context.Context, db QueryRower) (uint32, uint32, error) {
	if ctx == nil || db == nil {
		return 0, 0, errFenceReaderGrants
	}
	// Observe the ACL and layout under the same PostgreSQL snapshot.
	const query = `WITH layout(has_indexes, has_references, has_triggers) AS (` + fenceJournalLayoutQuery + `)
	SELECT database.oid, login.oid
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_namespace AS schema
	CROSS JOIN pg_catalog.pg_database AS database CROSS JOIN layout
	WHERE login.rolname = 'iori_workload_fence_reader'
	AND schema.nspname = 'iori_workload_fence' AND database.datname = pg_catalog.current_database()
` + readOnlyJournalACL + `	AND layout.has_indexes AND layout.has_references AND layout.has_triggers`
	var databaseOID, loginOID uint32
	if err := db.QueryRow(ctx, query, fenceDurableWriteHash, fenceNextHeadHash, "heads", "events").Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errFenceReaderGrants
	}
	return databaseOID, loginOID, nil
}

// CheckFenceJournalLayout checks the indexes, foreign keys, and triggers that
// the writer relies on in the installed workload fence journal.
func CheckFenceJournalLayout(ctx context.Context, db QueryRower) error {
	var indexes, references, triggers bool
	if err := db.QueryRow(ctx, fenceJournalLayoutQuery, fenceDurableWriteHash, fenceNextHeadHash).Scan(&indexes, &references, &triggers); err != nil {
		return fmt.Errorf("check journal schema: %w", err)
	}
	if !indexes || !references || !triggers {
		return fmt.Errorf("journal PostgreSQL schema differs from the runtime contract (indexes=%t, references=%t, triggers=%t)",
			indexes, references, triggers)
	}
	return nil
}

// Hashes of the exact prosrc from the installed workload fence contract.
const fenceDurableWriteHash = "8439adf8860a00657675c67135d6f273034e08677e5f5a4da0a4b0debd80ec6d"
const fenceNextHeadHash = "92e85e5268d6231696970bda64f11f66534e4195b458f56e90cc8a35a3bb5c97"

// Trigger type bits from pg_trigger encode ROW=1, BEFORE=2, INSERT=4,
// and UPDATE=16. The evidence trigger is an AFTER trigger.
const fenceJournalLayoutQuery = `WITH relations AS (
		SELECT c.oid, c.relname FROM pg_catalog.pg_class AS c
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = 'iori_workload_fence' AND c.relname IN ('heads', 'events')
	), expected_indexes(relation, keys, predicate, expression) AS (VALUES
		('heads', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id'], NULL::text, NULL::text),
		('heads', ARRAY['cluster_id','namespace_uid','object_name'], NULL, NULL),
		('heads', ARRAY['installation_id','account_id','project_id','application_id','environment_id','owner_id'], 'pending', NULL),
		('events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','sequence'], NULL, NULL),
		('events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','sequence','pending'], NULL, NULL),
		('events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','command_id',''],
			'command_id IS NOT NULL', 'command_state = ''reserved''::text')
	), journal_indexes AS (
		SELECT r.relname, ARRAY(
			SELECT coalesce(a.attname::text, '') FROM pg_catalog.unnest(i.indkey::smallint[]) WITH ORDINALITY AS key(attnum, position)
			LEFT JOIN pg_catalog.pg_attribute AS a ON a.attrelid = r.oid AND a.attnum = key.attnum ORDER BY key.position
		) AS keys,
		pg_catalog.btrim(pg_catalog.pg_get_expr(i.indpred, r.oid), '()') AS predicate,
		pg_catalog.btrim(pg_catalog.pg_get_expr(i.indexprs, r.oid), '()') AS expression
		FROM relations AS r JOIN pg_catalog.pg_index AS i ON i.indrelid = r.oid
		WHERE i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
		AND i.indnatts = i.indnkeyatts
	), expected_links(source, destination, keys, deferred) AS (VALUES
		('heads', 'events', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id','sequence','pending'], true),
		('events', 'heads', ARRAY['installation_id','account_id','project_id','application_id','environment_id','target_id'], false)
	), foreign_links AS (
		SELECT src.relname AS source, dst.relname AS destination, c.condeferrable AS deferred,
		ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS key(attnum, position)
			JOIN pg_catalog.pg_attribute AS a ON a.attrelid = src.oid AND a.attnum = key.attnum ORDER BY key.position) AS source_keys,
		ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.confkey) WITH ORDINALITY AS key(attnum, position)
			JOIN pg_catalog.pg_attribute AS a ON a.attrelid = dst.oid AND a.attnum = key.attnum ORDER BY key.position) AS destination_keys
		FROM pg_catalog.pg_constraint AS c JOIN relations AS src ON src.oid = c.conrelid
		JOIN relations AS dst ON dst.oid = c.confrelid
		WHERE c.contype = 'f' AND c.convalidated AND c.conenforced AND c.condeferrable = c.condeferred
		AND c.confupdtype = 'a' AND c.confdeltype = 'a' AND c.confmatchtype = 's'
		AND (SELECT count(*) = 4 FROM pg_catalog.pg_trigger AS t
			WHERE t.tgconstraint = c.oid AND t.tgisinternal AND t.tgenabled IN ('O', 'A'))
	), expected_triggers(relation, name, timing, deferred, body_hash) AS (VALUES
		('heads', 'require_durable_write', 23, false, $1::text),
		('heads', 'require_next_head', 21, true, $2::text),
		('events', 'require_durable_write', 7, false, $1::text)
	)
	SELECT NOT EXISTS (
		SELECT FROM expected_indexes AS want WHERE NOT EXISTS (
			SELECT FROM journal_indexes AS actual WHERE actual.relname = want.relation AND actual.keys = want.keys
			AND actual.predicate IS NOT DISTINCT FROM want.predicate AND actual.expression IS NOT DISTINCT FROM want.expression
		)
	), NOT EXISTS (
		SELECT FROM expected_links AS want WHERE NOT EXISTS (
			SELECT FROM foreign_links AS actual WHERE actual.source = want.source AND actual.destination = want.destination
			AND actual.source_keys = want.keys AND actual.destination_keys = want.keys AND actual.deferred = want.deferred
		)
	), NOT EXISTS (
		SELECT FROM expected_triggers AS want WHERE NOT EXISTS (
			SELECT FROM relations AS r JOIN pg_catalog.pg_trigger AS t ON t.tgrelid = r.oid
			JOIN pg_catalog.pg_proc AS p ON p.oid = t.tgfoid
			JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
			JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
			WHERE r.relname = want.relation AND t.tgname = want.name AND t.tgenabled = 'A'
			AND t.tgtype = want.timing AND t.tgdeferrable = want.deferred AND t.tginitdeferred = want.deferred
			AND NOT t.tgisinternal AND t.tgnargs = 0 AND t.tgqual IS NULL AND t.tgattr = ''::pg_catalog.int2vector
			AND n.nspname = 'iori_workload_fence' AND p.proname = want.name AND p.pronargs = 0
			AND l.lanname = 'plpgsql' AND p.prokind = 'f' AND p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype
			AND NOT p.prosecdef AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
			AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex') = want.body_hash
		)
	)`

// Both schemas have a pair of durable tables. Neither may give the reader
// write access, ownership or callable functions. The plan and fence grants
// remain separate, even though the same login is used for both.
const readOnlyJournalACL = `	AND login.rolcanlogin
	AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS other
		WHERE other.oid <> login.oid AND pg_catalog.pg_has_role(login.oid, other.oid, 'MEMBER'))
	AND login.oid <> database.datdba AND pg_catalog.has_database_privilege(login.oid, database.oid, 'CONNECT')
	AND NOT pg_catalog.has_database_privilege(login.oid, database.oid, 'CREATE')
	AND login.oid <> schema.nspowner AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
	AND NOT pg_catalog.has_schema_privilege(login.oid, schema.oid, 'CREATE')
	AND pg_catalog.has_function_privilege(login.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
	AND (SELECT count(*) = 2 FROM pg_catalog.pg_class AS relation
		WHERE relation.relnamespace = schema.oid AND relation.relname IN ($3, $4)
		AND relation.relkind = 'r' AND relation.relpersistence = 'p' AND NOT relation.relrowsecurity
		AND relation.relowner <> login.oid
		AND pg_catalog.has_table_privilege(login.oid, relation.oid, 'SELECT')
		AND NOT pg_catalog.has_table_privilege(login.oid, relation.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
		AND NOT pg_catalog.has_any_column_privilege(login.oid, relation.oid, 'INSERT, UPDATE, REFERENCES'))
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
		AND (login.oid = code.proowner OR pg_catalog.has_function_privilege(login.oid, code.oid, 'EXECUTE')))
`

// ObserveDeploymentAdmissionGrants verifies the reader of admitted Pods and
// approved plans on the primary without access to the records themselves.
func ObserveDeploymentAdmissionGrants(ctx context.Context, db QueryRower) (uint32, uint32, error) {
	if ctx == nil || db == nil {
		return 0, 0, errFenceReaderGrants
	}
	const query = `SELECT database.oid, login.oid
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_namespace AS schema
	CROSS JOIN pg_catalog.pg_database AS database
	WHERE login.rolname = $1 AND schema.nspname = $2 AND database.datname = pg_catalog.current_database()
` + readOnlyJournalACL
	var database, login uint32
	if err := db.QueryRow(ctx, query, "iori_workload_fence_reader", "iori_workload_plan", "approved_plans", "deployment_pod_admissions").Scan(&database, &login); err != nil || database == 0 || login == 0 {
		return 0, 0, errFenceReaderGrants
	}
	return database, login, nil
}
