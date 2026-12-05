// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	readerRole    = "iori_route_snapshot_reader"
	collectorRole = "iori_route_snapshot_collector"
)

// RetiredStore can invoke the installed history and capture routines for one
// route. Its connections have no direct privileges on the ledger tables.
type RetiredStore struct {
	reader, capture *pgxpool.Pool
	wal             store.WALAuthority
	scope           Scope
	key             routeKey
	controllerID    string
}

// OpenRetired binds a reader and an optional distinct collector to the same
// logical route ledger. The collector and controller are configured together.
func OpenRetired(ctx context.Context, readConfig, captureConfig *pgxpool.Config, wal store.WALAuthority, scope Scope, controllerID string) (*RetiredStore, error) {
	if readConfig == nil || wal == nil || !scope.Valid() || (captureConfig == nil) != (controllerID == "") ||
		(captureConfig != nil && (!idPattern.MatchString(controllerID) || readConfig.ConnConfig.User == captureConfig.ConnConfig.User)) {
		return nil, ErrInvalid
	}
	id, body, err := hashedJSON("iori/route-scope/v1", scope)
	if err != nil {
		return nil, ErrInvalid
	}
	key := routeKey{id: id, scope: body}
	pin := new(retiredDatabasePin)
	reader, err := newRoutePool(ctx, readConfig, retiredAdmission(pin, key, readerRole, nil))
	if err != nil {
		return nil, err
	}
	result := &RetiredStore{reader: reader, wal: wal, scope: scope, key: key, controllerID: controllerID}
	if captureConfig != nil {
		capture, err := newRoutePool(ctx, captureConfig, retiredAdmission(pin, key, collectorRole, &controllerID))
		if err != nil {
			result.Close()
			return nil, err
		}
		result.capture = capture
	}
	return result, nil
}

func (s *RetiredStore) Close() {
	s.reader.Close()
	if s.capture != nil {
		s.capture.Close()
	}
}

type retiredDatabase struct {
	name, cluster string
	oid           uint32
}

type retiredDatabasePin struct {
	mu       sync.Mutex
	database retiredDatabase
}

func retiredAdmission(pin *retiredDatabasePin, key routeKey, role string, controller *string) func(context.Context, *pgx.Conn) error {
	return func(ctx context.Context, conn *pgx.Conn) error {
		database, err := checkRetiredAdmission(ctx, conn, key, role, controller)
		if err != nil {
			return err
		}
		pin.mu.Lock()
		defer pin.mu.Unlock()
		if pin.database == (retiredDatabase{}) {
			pin.database = database
		}
		if pin.database != database {
			return ErrUnavailable
		}
		return nil
	}
}

func checkRetiredAdmission(ctx context.Context, conn *pgx.Conn, key routeKey, role string, controller *string) (retiredDatabase, error) {
	// Hash prosrc exactly as installed by the route ledger SQL contract.
	const profileHash = "cfe9d25261e633c62597f446779f9b15449a04dba271c67e4776a73974513350"
	const readHash = "865dcc0252a3010a1b0d07981b9b3cc4de3b9f78cb7c96e9313723c0d45a4763"
	const captureHash = "db2df1f8a2fd0a89c419d3d43adb478a37e0046f5475f82722801a54e5962959"
	const sql = `WITH functions(id, hash, volatility, settings, language, result_type, result_set) AS (
		VALUES
			(pg_catalog.to_regprocedure('iori_route.snapshot_profile(jsonb,text)')::oid, $2::text,
				's'::"char", ARRAY['search_path=pg_catalog, pg_temp'], 'sql', 'boolean'::regtype, false),
			(pg_catalog.to_regprocedure('iori_route.read_retired(text,jsonb,text[])')::oid, $3::text,
				's'::"char", ARRAY['search_path=pg_catalog, pg_temp'], 'plpgsql', 'record'::regtype, true),
			(pg_catalog.to_regprocedure('iori_route.capture_retired(text,jsonb,bigint,bigint,bigint,text,text,text)')::oid, $4::text,
				'v'::"char", ARRAY['search_path=pg_catalog, pg_temp', 'TimeZone=UTC'], 'plpgsql', 'jsonb'::regtype, false)
	)
	SELECT database.datname, database.oid, control.system_identifier::text
	FROM pg_catalog.pg_database AS database
	CROSS JOIN pg_catalog.pg_namespace AS schema
	CROSS JOIN pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_roles AS expected
	CROSS JOIN pg_catalog.pg_control_system() AS control
	WHERE database.datname = pg_catalog.current_database() AND schema.nspname = 'iori_route'
	AND login.rolname = session_user AND login.rolcanlogin AND current_user = session_user
	AND expected.rolname = $1 AND NOT expected.rolcanlogin AND pg_catalog.pg_has_role(login.oid, expected.oid, 'USAGE')
	AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
	AND NOT EXISTS (
		SELECT FROM pg_catalog.pg_roles AS reachable
		WHERE pg_catalog.pg_has_role(login.oid, reachable.oid, 'MEMBER')
		AND (reachable.rolsuper OR reachable.rolbypassrls OR reachable.rolcreaterole OR reachable.rolcreatedb OR reachable.rolreplication
			OR reachable.rolname ~ '^pg_' OR reachable.oid IN (database.datdba, schema.nspowner)
			OR reachable.rolname IN ('iori_runtime', 'iori_owner', 'iori_resolver', 'iori_route_runtime')
			OR (reachable.rolname IN ('iori_route_snapshot_reader', 'iori_route_snapshot_collector') AND reachable.oid <> expected.oid)
			OR pg_catalog.has_database_privilege(reachable.oid, database.oid, 'CREATE')
			OR pg_catalog.has_schema_privilege(reachable.oid, schema.oid, 'CREATE')
			OR EXISTS (
				SELECT FROM pg_catalog.pg_class AS relation
				WHERE relation.relnamespace = schema.oid AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
				AND (reachable.oid = relation.relowner
					OR pg_catalog.has_table_privilege(reachable.oid, relation.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
					OR pg_catalog.has_any_column_privilege(reachable.oid, relation.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))
			)
			OR EXISTS (
				SELECT FROM pg_catalog.pg_proc AS code
				WHERE code.pronamespace = schema.oid AND pg_catalog.has_function_privilege(reachable.oid, code.oid, 'EXECUTE')
				AND code.oid NOT IN (pg_catalog.to_regprocedure('iori_route.snapshot_profile(jsonb,text)'),
					CASE WHEN $1 = 'iori_route_snapshot_reader' THEN pg_catalog.to_regprocedure('iori_route.read_retired(text,jsonb,text[])')
					ELSE pg_catalog.to_regprocedure('iori_route.capture_retired(text,jsonb,bigint,bigint,bigint,text,text,text)') END)
			))
	)
	AND (SELECT count(*) = 5 FROM pg_catalog.pg_class AS relation WHERE relation.relnamespace = schema.oid
		AND relation.relname IN ('routes', 'commands', 'requests', 'retired_snapshots', 'snapshot_access')
		AND relation.relkind = 'r' AND relation.relpersistence = 'p' AND NOT relation.relrowsecurity AND relation.relowner = schema.nspowner)
	AND (SELECT count(*) = 2 FROM pg_catalog.pg_class AS protected
		WHERE protected.relnamespace = schema.oid AND protected.relname IN ('retired_snapshots', 'snapshot_access')
		AND EXISTS (SELECT FROM pg_catalog.pg_constraint AS pk
			WHERE pk.conrelid = protected.oid AND pk.contype = 'p' AND NOT pk.condeferrable AND pk.convalidated
			AND pg_catalog.pg_get_constraintdef(pk.oid) = CASE WHEN protected.relname = 'retired_snapshots'
				THEN 'PRIMARY KEY (scope_key, snapshot_id)' ELSE 'PRIMARY KEY (login_oid)' END)
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(protected.relacl) AS acl WHERE acl.grantee <> protected.relowner)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute AS col
			CROSS JOIN LATERAL pg_catalog.aclexplode(col.attacl) AS acl
			WHERE col.attrelid = protected.oid AND col.attnum > 0 AND NOT col.attisdropped AND acl.grantee <> protected.relowner)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_rewrite AS rewrite WHERE rewrite.ev_class = protected.oid)
		AND (protected.relname = 'snapshot_access' OR (
			SELECT count(*) = 1 AND bool_and(guard.tgname = 'require_durable_write' AND guard.tgtype = 7
				AND guard.tgenabled = 'A' AND guard.tgqual IS NULL
				AND guard.tgfoid = pg_catalog.to_regprocedure('iori_route.require_durable_write()')
				AND code.proowner = schema.nspowner AND NOT code.prosecdef
				AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
				AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $5)
			FROM pg_catalog.pg_trigger AS guard JOIN pg_catalog.pg_proc AS code ON code.oid = guard.tgfoid
			WHERE guard.tgrelid = protected.oid AND NOT guard.tgisinternal)))
	AND (SELECT count(*) = 3 FROM functions AS f
		JOIN pg_catalog.pg_proc AS code ON code.oid = f.id
		JOIN pg_catalog.pg_language AS lang ON lang.oid = code.prolang
		WHERE code.pronamespace = schema.oid AND code.proowner = schema.nspowner AND code.prosecdef
		AND code.prokind = 'f' AND code.provolatile = f.volatility AND code.proconfig = f.settings AND NOT code.proisstrict
		AND code.prorettype = f.result_type AND code.proretset = f.result_set AND lang.lanname = f.language
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = f.hash
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(COALESCE(code.proacl, pg_catalog.acldefault('f', code.proowner))) AS acl
			WHERE acl.grantee = 0)
		AND pg_catalog.has_function_privilege(login.oid, code.oid, 'EXECUTE') IS NOT DISTINCT FROM
			(code.proname = 'snapshot_profile'
				OR (code.proname = 'read_retired' AND $1 = 'iori_route_snapshot_reader')
				OR (code.proname = 'capture_retired' AND $1 = 'iori_route_snapshot_collector')))
	AND pg_catalog.current_setting('server_encoding') = 'UTF8'
	AND pg_catalog.current_setting('fsync') = 'on' AND pg_catalog.current_setting('full_page_writes') = 'on'
	AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')`
	var current retiredDatabase
	if err := conn.QueryRow(ctx, sql, role, profileHash, readHash, captureHash, routeDurableWriteHash).Scan(&current.name, &current.oid, &current.cluster); err != nil {
		return retiredDatabase{}, ErrUnavailable
	}
	var permitted bool
	if err := conn.QueryRow(ctx, `SELECT iori_route.snapshot_profile($1::jsonb, $2::text)`, key.scope, controller).Scan(&permitted); err != nil || !permitted {
		return retiredDatabase{}, ErrUnavailable
	}
	return current, nil
}
