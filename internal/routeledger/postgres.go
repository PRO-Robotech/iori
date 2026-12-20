// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

type Store struct {
	pool         *pgxpool.Pool
	wal          store.WALAuthority
	declarations DeclarationAuthority
}

// Open accepts a pool profile for the dedicated route ledger login. The caller
// supplies the same protected primary and remote WAL authority as other owners.
func Open(ctx context.Context, cfg *pgxpool.Config, wal store.WALAuthority) (*Store, error) {
	return open(ctx, cfg, wal, nil)
}

// OpenWithDeclarations enables commands that change the pool. The authority
// independently reads the current approved Iori declaration for new commands.
func OpenWithDeclarations(ctx context.Context, cfg *pgxpool.Config, wal store.WALAuthority, declarations DeclarationAuthority) (*Store, error) {
	if declarations == nil {
		return nil, ErrInvalid
	}
	return open(ctx, cfg, wal, declarations)
}

func open(ctx context.Context, cfg *pgxpool.Config, wal store.WALAuthority, declarations DeclarationAuthority) (*Store, error) {
	if cfg == nil || wal == nil {
		return nil, ErrUnavailable
	}
	pool, err := newRoutePool(ctx, cfg, checkAdmission)
	if err != nil {
		return nil, err
	}
	return &Store{pool: pool, wal: wal, declarations: declarations}, nil
}

func newRoutePool(ctx context.Context, cfg *pgxpool.Config, admit func(context.Context, *pgx.Conn) error) (*pgxpool.Pool, error) {
	cfg = cfg.Copy()
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validate := cfg.ConnConfig.ValidateConnect
	cfg.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return err
		}
		if validate != nil {
			return validate(ctx, conn)
		}
		return nil
	}
	after := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if after != nil {
			if err := after(ctx, conn); err != nil {
				return err
			}
		}
		return admit(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return pool, nil
}

func (s *Store) Close() { s.pool.Close() }

const routeDurableWriteHash = "2fa0f21b18e5b2d7a1b85ba7cb94d346a9f957dee189fef7c4d7b2c6727f8109"

func checkAdmission(ctx context.Context, conn *pgx.Conn) error {
	// Hash the trigger bodies as stored in pg_proc by the route SQL contract.
	const completionGuard = "509480e4a47aa6ef683889165c9cb8b69345e4d21a562922ec7e9924593fe415"
	const fenceCheckpoint = "b95684c4bf673fc1198bc29acdfd5fe05e918eec50afdb385b0c1601569a1585"
	const poolProvenanceGuard = "7594b8d6c9319e30219559d240e708b164019419362b9b73a887a6a8c24881ca"
	const sql = `SELECT current_user = session_user AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('iori_owner', 'iori_runtime', 'iori_resolver', 'pg_database_owner',
					'pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files', 'pg_write_server_files',
					'pg_execute_server_program', 'iori_route_snapshot_reader', 'iori_route_snapshot_collector',
					'iori_route_active_reader', 'iori_route_active_collector') OR role.oid = database.datdba
				OR pg_catalog.has_database_privilege(role.oid, database.oid, 'CREATE')
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR EXISTS (
					SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
					AND pg_catalog.has_function_privilege(role.oid, code.oid, 'EXECUTE')
				)
				OR EXISTS (
					SELECT FROM pg_catalog.pg_class AS relation
					WHERE relation.relnamespace = schema.oid AND relation.relname IN
						('routes', 'commands', 'requests', 'retired_snapshots', 'active_starts', 'active_snapshots', 'snapshot_access', 'rollout_slots')
					AND (role.oid = relation.relowner
						OR pg_catalog.has_table_privilege(role.oid, relation.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
						OR (relation.relname IN ('retired_snapshots', 'active_starts', 'active_snapshots', 'snapshot_access')
							AND pg_catalog.has_any_column_privilege(role.oid, relation.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))
						OR EXISTS (
							SELECT FROM pg_catalog.pg_attribute AS col
							WHERE col.attrelid = relation.oid AND col.attnum > 0 AND NOT col.attisdropped
							AND NOT (relation.relname = 'routes' AND col.attname NOT IN ('scope_key', 'target_key', 'scope')
								OR relation.relname = 'requests' AND col.attname IN ('completed', 'http_outcome')
								OR relation.relname = 'rollout_slots' AND col.attname IN ('epoch', 'edit', 'result', 'settled_at'))
							AND pg_catalog.has_column_privilege(role.oid, relation.oid, col.attnum, 'UPDATE')
						))
				))
		)
		AND (
			SELECT count(*) = 8 AND bool_and(relation.relkind = 'r' AND relation.relpersistence = 'p'
				AND NOT relation.relrowsecurity AND NOT pg_catalog.pg_has_role(session_user, relation.relowner, 'MEMBER')
				AND pg_catalog.has_table_privilege(session_user, relation.oid, 'SELECT')
					IS NOT DISTINCT FROM (relation.relname IN ('routes', 'commands', 'requests', 'rollout_slots'))
				AND pg_catalog.has_table_privilege(session_user, relation.oid, 'INSERT')
					IS NOT DISTINCT FROM (relation.relname IN ('routes', 'commands', 'requests'))
				AND (relation.relname = 'snapshot_access' OR EXISTS (
					SELECT FROM pg_catalog.pg_trigger AS guard JOIN pg_catalog.pg_proc AS code ON code.oid = guard.tgfoid
					WHERE guard.tgrelid = relation.oid AND guard.tgname = 'require_durable_write' AND guard.tgenabled = 'A'
					AND guard.tgfoid = 'iori_route.require_durable_write()'::regprocedure
					AND guard.tgtype = CASE WHEN relation.relname IN
						('commands', 'retired_snapshots', 'active_starts', 'active_snapshots') THEN 7 ELSE 23 END
					AND guard.tgqual IS NULL AND NOT code.prosecdef AND NOT pg_catalog.pg_has_role(session_user, code.proowner, 'MEMBER')
					AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $1
				))
				AND (relation.relname <> 'requests' OR EXISTS (
					SELECT FROM pg_catalog.pg_trigger AS guard JOIN pg_catalog.pg_proc AS code ON code.oid = guard.tgfoid
					WHERE guard.tgrelid = relation.oid AND guard.tgname = 'guard_request_completion' AND guard.tgenabled = 'A'
					AND guard.tgfoid = 'iori_route.guard_request_completion()'::regprocedure AND guard.tgtype = 23
					AND guard.tgqual IS NULL AND NOT code.prosecdef AND NOT pg_catalog.pg_has_role(session_user, code.proowner, 'MEMBER')
					AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $2
				))
				AND (relation.relname <> 'requests' OR EXISTS (
					SELECT FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = relation.oid AND col.attname = 'http_outcome'
					AND col.attnum > 0 AND NOT col.attisdropped AND col.atttypid = 'jsonb'::regtype
				))
				AND EXISTS (
					SELECT FROM pg_catalog.pg_constraint AS pk
					WHERE pk.conrelid = relation.oid AND pk.contype = 'p' AND NOT pk.condeferrable
					AND pg_catalog.pg_get_constraintdef(pk.oid) = CASE relation.relname
						WHEN 'routes' THEN 'PRIMARY KEY (scope_key)'
						WHEN 'requests' THEN 'PRIMARY KEY (scope_key, request_id)'
						WHEN 'commands' THEN 'PRIMARY KEY (scope_key, command_id)'
						WHEN 'retired_snapshots' THEN 'PRIMARY KEY (scope_key, snapshot_id)'
						WHEN 'active_starts' THEN 'PRIMARY KEY (scope_key, snapshot_id)'
						WHEN 'active_snapshots' THEN 'PRIMARY KEY (scope_key, snapshot_id)'
						WHEN 'snapshot_access' THEN 'PRIMARY KEY (login_oid)'
						WHEN 'rollout_slots' THEN 'PRIMARY KEY (scope_key, target_id)' END
				)
				AND (relation.relname <> 'routes' OR EXISTS (
					SELECT FROM pg_catalog.pg_constraint AS uniqueness
					WHERE uniqueness.conrelid = relation.oid AND uniqueness.contype = 'u' AND NOT uniqueness.condeferrable
					AND pg_catalog.pg_get_constraintdef(uniqueness.oid) = 'UNIQUE (target_key)'
				))
				AND (relation.relname <> 'rollout_slots' OR (
					(SELECT count(DISTINCT binding.columns) = 3 FROM pg_catalog.pg_constraint AS uniqueness
						CROSS JOIN LATERAL (
							SELECT pg_catalog.string_agg(col.attname::text, ',' ORDER BY member.position) AS columns
							FROM pg_catalog.unnest(uniqueness.conkey) WITH ORDINALITY AS member(number, position)
							JOIN pg_catalog.pg_attribute AS col ON col.attrelid = relation.oid AND col.attnum = member.number
						) AS binding
						WHERE uniqueness.conrelid = relation.oid AND uniqueness.contype = 'u' AND NOT uniqueness.condeferrable AND uniqueness.convalidated
						AND binding.columns IN ('scope_key,position', 'cluster_id,namespace_uid,deployment_uid', 'scope_key,deployment_uid'))
					AND EXISTS (SELECT FROM pg_catalog.pg_constraint AS link
						WHERE link.conrelid = relation.oid AND link.contype = 'f' AND link.convalidated AND NOT link.condeferrable
						AND link.confrelid = pg_catalog.to_regclass('iori_route.routes')
						AND pg_catalog.pg_get_constraintdef(link.oid) = 'FOREIGN KEY (scope_key) REFERENCES iori_route.routes(scope_key)')
					AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute AS col
						WHERE col.attrelid = relation.oid AND col.attnum > 0 AND NOT col.attisdropped
						AND pg_catalog.has_column_privilege(session_user, relation.oid, col.attnum, 'INSERT') IS DISTINCT FROM
							(col.attname IN ('scope_key', 'position', 'target_id', 'cluster_id', 'namespace_uid', 'deployment_uid')))
				))
				AND (relation.relname <> 'routes' OR (
					SELECT count(*) = 2 FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = relation.oid AND col.attname IN ('removed_at_revision', 'withdrawn_fence_revision')
					AND col.attnum > 0 AND NOT col.attisdropped AND NOT col.attnotnull AND col.atttypid = 'bigint'::regtype
				))
				AND (relation.relname <> 'routes' OR EXISTS (
					SELECT FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = relation.oid AND col.attname = 'closed_at'
					AND col.attnum > 0 AND NOT col.attisdropped AND NOT col.attnotnull AND NOT col.atthasdef
					AND col.atttypid = 'timestamptz'::regtype AND col.atttypmod = -1
				))
				AND (relation.relname <> 'routes' OR EXISTS (
					SELECT FROM pg_catalog.pg_trigger AS guard JOIN pg_catalog.pg_proc AS code ON code.oid = guard.tgfoid
					WHERE guard.tgrelid = relation.oid AND guard.tgname = 'stamp_closed_fence' AND guard.tgenabled = 'A'
					AND guard.tgfoid = 'iori_route.stamp_closed_fence()'::regprocedure AND guard.tgtype = 23
					AND guard.tgqual IS NULL AND guard.tgattr = ''::int2vector AND guard.tgnargs = 0
					AND NOT code.prosecdef AND NOT pg_catalog.pg_has_role(session_user, code.proowner, 'MEMBER')
					AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
					AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $3
				))
				AND (relation.relname <> 'routes' OR EXISTS (
					SELECT FROM pg_catalog.pg_trigger AS guard JOIN pg_catalog.pg_proc AS code ON code.oid = guard.tgfoid
					JOIN pg_catalog.pg_attribute AS pool ON pool.attrelid = relation.oid AND pool.attname = 'pool' AND NOT pool.attisdropped
					JOIN pg_catalog.pg_attribute AS publication ON publication.attrelid = relation.oid
						AND publication.attname = 'pool_command_id' AND NOT publication.attisdropped
					WHERE guard.tgrelid = relation.oid AND guard.tgname = 'clear_legacy_pool_provenance' AND guard.tgenabled = 'A'
					AND guard.tgfoid = 'iori_route.clear_legacy_pool_provenance()'::regprocedure AND guard.tgtype = 19
					AND guard.tgqual IS NULL AND guard.tgattr::text = pool.attnum::text || ' ' || publication.attnum::text AND guard.tgnargs = 0
					AND NOT code.prosecdef AND NOT pg_catalog.pg_has_role(session_user, code.proowner, 'MEMBER')
					AND code.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
					AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(code.prosrc, 'UTF8')), 'hex') = $4
				))
				AND (relation.relname <> 'retired_snapshots' OR EXISTS (
					SELECT FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = relation.oid AND col.attname = 'snapshot'
					AND col.attnum > 0 AND NOT col.attisdropped AND col.attnotnull AND col.atttypid = 'jsonb'::regtype
				))
				AND (relation.relname <> 'commands' OR EXISTS (
					SELECT FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = relation.oid AND col.attname = 'workload_provenance'
					AND col.attnum > 0 AND NOT col.attisdropped AND NOT col.attnotnull AND col.atttypid = 'jsonb'::regtype
				))
				AND (relation.relname <> 'commands' OR (
					(SELECT count(*) = 2 FROM pg_catalog.pg_attribute AS col
						WHERE col.attrelid = relation.oid AND col.attnum > 0 AND NOT col.attisdropped AND NOT col.attnotnull
							AND NOT col.atthasdef AND ((col.attname = 'edge_version' AND col.atttypid = 'bigint'::regtype)
								OR (col.attname = 'expired_unapplied_at' AND col.atttypid = 'timestamptz'::regtype)))
					AND EXISTS (SELECT FROM pg_catalog.pg_constraint AS outcome
						WHERE outcome.conrelid = relation.oid AND outcome.conname = 'commands_outcome' AND outcome.contype = 'c'
						AND outcome.convalidated AND pg_catalog.pg_get_expr(outcome.conbin, relation.oid) =
							'(((edge_version IS NOT NULL) AND (expired_unapplied_at IS NULL)) OR ((edge_version IS NULL) AND (workload_provenance IS NULL) AND (expired_unapplied_at IS NOT NULL) AND isfinite(expired_unapplied_at)))')
				))
				AND (relation.relname NOT IN ('routes', 'requests') OR EXISTS (
					SELECT FROM pg_catalog.pg_constraint AS link
					WHERE link.conrelid = relation.oid AND link.confrelid = pg_catalog.to_regclass('iori_route.commands')
						AND link.contype = 'f' AND link.convalidated AND NOT link.condeferrable
						AND pg_catalog.pg_get_constraintdef(link.oid) =
							'FOREIGN KEY (scope_key, pool_command_id) REFERENCES iori_route.commands(scope_key, command_id)'
				))
				AND NOT EXISTS (
					SELECT FROM pg_catalog.pg_attribute AS col
					WHERE col.attrelid = relation.oid AND col.attnum > 0 AND NOT col.attisdropped
					AND pg_catalog.has_column_privilege(session_user, relation.oid, col.attnum, 'UPDATE')
				IS DISTINCT FROM (relation.relname = 'routes' AND col.attname NOT IN ('scope_key', 'target_key', 'scope')
						OR relation.relname = 'requests' AND col.attname IN ('completed', 'http_outcome')
						OR relation.relname = 'rollout_slots' AND col.attname IN ('epoch', 'edit', 'result', 'settled_at'))
				)
			)
			FROM pg_catalog.pg_class AS relation
			WHERE relation.relnamespace = schema.oid AND relation.relname IN
				('routes', 'commands', 'requests', 'retired_snapshots', 'active_starts', 'active_snapshots', 'snapshot_access', 'rollout_slots')
		)
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_database AS database
	CROSS JOIN pg_catalog.pg_namespace AS schema
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_route_runtime'
		AND database.datname = pg_catalog.current_database() AND schema.nspname = 'iori_route'`
	var allowed bool
	if err := conn.QueryRow(ctx, sql, routeDurableWriteHash, completionGuard, fenceCheckpoint, poolProvenanceGuard).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}

type routeKey struct {
	id    string
	scope []byte
}

func transact[T any](ctx context.Context, s *Store, scope Scope, apply func(pgx.Tx, routeKey) (T, error)) (T, error) {
	return transactRoute(ctx, s, scope, pgx.ReadCommitted, pgx.ReadWrite, apply)
}

func transactDispatch[T any](ctx context.Context, s *Store, scope Scope, apply func(pgx.Tx, routeKey) (T, error)) (T, error) {
	return transactRouteWithWAL(ctx, s, scope, pgx.ReadCommitted, pgx.ReadWrite, store.WithWALLocalFlush, apply)
}

func transactRoute[T any](ctx context.Context, s *Store, scope Scope, isolation pgx.TxIsoLevel, access pgx.TxAccessMode,
	apply func(pgx.Tx, routeKey) (T, error)) (T, error) {
	return transactRouteWithWAL(ctx, s, scope, isolation, access, store.WithWAL, apply)
}

type routeWALTransaction func(context.Context, *pgxpool.Pool, store.WALAuthority, pgx.TxIsoLevel, pgx.TxAccessMode,
	func(pgx.Tx) (bool, error)) error

func transactRouteWithWAL[T any](ctx context.Context, s *Store, scope Scope, isolation pgx.TxIsoLevel, access pgx.TxAccessMode,
	withWAL routeWALTransaction, apply func(pgx.Tx, routeKey) (T, error)) (T, error) {
	var result, zero T
	if !scope.Valid() {
		return zero, ErrInvalid
	}
	id, body, err := hashedJSON("iori/route-scope/v1", scope)
	if err != nil {
		return zero, ErrInvalid
	}
	err = withWAL(ctx, s.pool, s.wal, isolation, access, func(tx pgx.Tx) (bool, error) {
		var err error
		result, err = apply(tx, routeKey{id: id, scope: body})
		return err == nil, err
	})
	switch err {
	case nil:
		return result, nil
	case ErrInvalid, ErrUnavailable, ErrConflict, ErrStale, ErrNoBackend, ErrDrainRequired:
		return zero, err
	default:
		return zero, ErrUnavailable
	}
}

type routeState struct {
	FenceState
	barrierDigest          *string
	closedAt               *time.Time
	pool                   []Backend
	removedAtRevision      *int64
	withdrawnFenceRevision *int64
	poolCommandID          *string
}

const routeStateQuery = `SELECT generation, revision, targets_digest, controller_id, opened, barrier_digest, edge_version, pool,
		removed_at_revision, withdrawn_fence_revision, closed_at, pool_command_id
		FROM ONLY iori_route.routes WHERE scope_key = $1 AND scope = $2::jsonb`

func lockRoute(ctx context.Context, tx pgx.Tx, key routeKey) (routeState, error) {
	return scanRouteState(tx.QueryRow(ctx, routeStateQuery+` FOR UPDATE`, key.id, key.scope))
}

func scanRouteState(row pgx.Row) (routeState, error) {
	var state routeState
	err := row.Scan(&state.Fence.Generation, &state.Fence.Revision,
		&state.Fence.TargetsDigest, &state.Fence.ControllerID, &state.Open, &state.barrierDigest, &state.EdgeVersion, &state.pool,
		&state.removedAtRevision, &state.withdrawnFenceRevision, &state.closedAt, &state.poolCommandID)
	if err != nil {
		return routeState{}, err
	}
	canonical, ok := canonicalPool(state.pool)
	if !ok || !slices.Equal(canonical, state.pool) || !state.Fence.valid() || state.EdgeVersion < 1 ||
		state.Open != (state.barrierDigest != nil) || (state.barrierDigest != nil && !digestPattern.MatchString(*state.barrierDigest)) ||
		(state.closedAt != nil && state.closedAt.Unix() <= 0) ||
		(state.poolCommandID != nil && (len(state.pool) == 0 || !idPattern.MatchString(*state.poolCommandID))) ||
		(state.removedAtRevision == nil) != (state.withdrawnFenceRevision == nil) {
		return routeState{}, ErrUnavailable
	}
	if state.removedAtRevision != nil && (len(state.pool) != 0 || *state.removedAtRevision < 2 ||
		*state.withdrawnFenceRevision < *state.removedAtRevision || *state.withdrawnFenceRevision > state.Fence.Revision) {
		return routeState{}, ErrUnavailable
	}
	if state.removedAtRevision != nil {
		state.RemovedAtRevision = *state.removedAtRevision
	}
	return state, nil
}

// CloseFence closes pool mutations for a new assignment pair while leaving the
// previous pool serving. A replay returns the current state of the exact pair.
func (s *Store) CloseFence(ctx context.Context, scope Scope, fence Fence) (FenceState, error) {
	return s.closeFence(ctx, scope, fence, nil)
}

func (s *Store) closeFence(ctx context.Context, scope Scope, fence Fence, authorize func() error) (FenceState, error) {
	if !fence.valid() {
		return FenceState{}, ErrInvalid
	}
	target, _, err := hashedJSON("iori/route-target/v1", struct {
		InstallationID, TargetID string
		Address                  store.Address
	}{scope.InstallationID, scope.TargetID, scope.Address})
	if err != nil {
		return FenceState{}, ErrInvalid
	}
	return transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (FenceState, error) {
		state, err := lockRoute(ctx, tx, key)
		if errors.Is(err, pgx.ErrNoRows) {
			// A first close has no row to lock. Serialize creation and recheck
			// under the row lock if another close installed it while we waited.
			const serializeCreation = `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('iori_route:' || $1, 0))`
			if _, err := tx.Exec(ctx, serializeCreation, key.id); err != nil {
				return FenceState{}, err
			}
			state, err = lockRoute(ctx, tx, key)
		}
		creating := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !creating {
			return FenceState{}, err
		}
		if !creating && state.Fence != fence {
			current := state.Fence
			if fence.Generation < current.Generation || fence.Revision < current.Revision ||
				(fence.Generation == current.Generation && (fence.Revision == current.Revision ||
					fence.TargetsDigest != current.TargetsDigest || fence.ControllerID != current.ControllerID)) {
				return FenceState{}, ErrStale
			}
		}
		if authorize != nil {
			if err := authorize(); err != nil {
				return FenceState{}, err
			}
		}
		if creating {
			const insert = `INSERT INTO iori_route.routes
				(scope_key, target_key, scope, generation, revision, targets_digest, controller_id, opened, edge_version, pool)
				VALUES ($1, $2, $3, $4, $5, $6, $7, false, 1, '[]'::jsonb)`
			_, err := tx.Exec(ctx, insert, key.id, target, key.scope, fence.Generation, fence.Revision, fence.TargetsDigest, fence.ControllerID)
			if fault := pgfault.Classify(err); fault.Is(pgfault.Unique) && fault.Constraint == "routes_target_key_key" {
				return FenceState{}, ErrConflict
			}
			return FenceState{Fence: fence, EdgeVersion: 1}, err
		}
		if state.Fence == fence {
			if !state.Open && state.closedAt == nil {
				// A pre-migration close has no trustworthy timestamp. Start its
				// observation interval at this confirmed, still-closed state.
				const checkpoint = `UPDATE ONLY iori_route.routes SET closed_at = pg_catalog.clock_timestamp() WHERE scope_key = $1`
				_, err = tx.Exec(ctx, checkpoint, key.id)
			}
			return state.FenceState, err
		}
		const advance = `UPDATE ONLY iori_route.routes SET generation = $2, revision = $3,
			targets_digest = $4, controller_id = $5, opened = false, barrier_digest = NULL
			WHERE scope_key = $1`
		_, err = tx.Exec(ctx, advance, key.id, fence.Generation, fence.Revision, fence.TargetsDigest, fence.ControllerID)
		return FenceState{Fence: fence, EdgeVersion: state.EdgeVersion, RemovedAtRevision: state.RemovedAtRevision}, err
	})
}

func (s *Store) OpenFence(ctx context.Context, scope Scope, fence Fence, permit OpeningPermit) (FenceState, error) {
	if !fence.valid() || !permit.validFor(scope, fence) {
		return FenceState{}, ErrInvalid
	}
	return transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (FenceState, error) {
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return FenceState{}, err
		}
		if state.Fence != fence {
			return FenceState{}, ErrStale
		}
		if state.Open {
			if *state.barrierDigest != permit.BarrierDigest {
				return FenceState{}, ErrConflict
			}
			return state.FenceState, nil
		}
		return writeOpenFence(ctx, tx, key, state.FenceState, permit.BarrierDigest, permit.ExpiresAt)
	})
}

func writeOpenFence(ctx context.Context, tx pgx.Tx, key routeKey, state FenceState, digest string, expires time.Time) (FenceState, error) {
	const open = `UPDATE ONLY iori_route.routes SET opened = true, barrier_digest = $2
		WHERE scope_key = $1 AND pg_catalog.clock_timestamp() < $3`
	changed, err := tx.Exec(ctx, open, key.id, digest, expires)
	if err != nil {
		return FenceState{}, err
	}
	if changed.RowsAffected() != 1 {
		return FenceState{}, ErrStale
	}
	state.Open = true
	return state, nil
}
