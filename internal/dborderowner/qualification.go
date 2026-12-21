// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// QualificationOrder is a single snapshot of admission and both effect fences.
type QualificationOrder struct {
	Accepted AcceptedOrder
	Frozen   bool
	Closed   bool
}

// QualificationReader exposes read-only state for a single enrolled Environment.
type QualificationReader struct{ registry *Store }

func OpenQualificationReader(ctx context.Context, database *pgxpool.Config, scope Scope, wal store.WALAuthority) (*QualificationReader, error) {
	if !scope.valid() {
		return nil, ErrInvalid
	}
	registry, err := openRegistry(ctx, database, Config{Scope: scope}, wal, func(ctx context.Context, conn *pgx.Conn) error {
		return checkQualificationRole(ctx, conn, scope)
	})
	if err != nil {
		return nil, err
	}
	registry.authorizeRead = func(ctx context.Context, tx pgx.Tx) error {
		return checkQualificationRole(ctx, tx, scope)
	}
	return &QualificationReader{registry: registry}, nil
}

func (r *QualificationReader) Close() { r.registry.Close() }

// Read confirms a repeatable-read, read-only snapshot against the WAL authority.
// In particular, an unavailable or misconfigured fence cannot look open.
func (r *QualificationReader) Read(ctx context.Context, order EffectOrder) (QualificationOrder, error) {
	if r == nil || r.registry == nil || ctx == nil || !order.valid() {
		return QualificationOrder{}, ErrInvalid
	}
	return readQualificationOrder(ctx, r.registry, order)
}

// PublishedQualificationReader only returns an order when the capture
// controller attests that exact WAL-confirmed snapshot. It cannot read a
// frozen descriptor or authorize a metadata grant.
type PublishedQualificationReader struct{ registry *Store }

func OpenPublishedQualificationReader(ctx context.Context, database *pgxpool.Config, scope Scope, wal store.WALAuthority) (*PublishedQualificationReader, error) {
	if ctx == nil || !scope.valid() {
		return nil, ErrInvalid
	}
	// The configured connection already authenticates the directory's login
	// and OID. Only authorize the session for its actual enrolled scope here.
	registry, err := newRegistry(ctx, database, Config{Scope: scope}, wal, nil, true)
	if err != nil {
		return nil, err
	}
	registry.authorizeRead = func(ctx context.Context, tx pgx.Tx) error {
		const query = `SELECT current_user = session_user AND pg_catalog.pg_has_role(session_user, 'iori_db_order_qualification', 'USAGE')
			AND iori_db_order.scope_matches($1,$2,$3,$4,$5)`
		var allowed bool
		if err := tx.QueryRow(ctx, query, scopeArgs(scope)...).Scan(&allowed); err != nil || !allowed {
			return ErrUnavailable
		}
		return nil
	}
	return &PublishedQualificationReader{registry: registry}, nil
}

func (r *PublishedQualificationReader) Close() { r.registry.Close() }

// ReadOpen requires a fresh proof even if RLS returns no visible fences.
// Ask for the signed observation after releasing the SQL connection and confirming WAL.
func (r *PublishedQualificationReader) ReadOpen(ctx context.Context, order EffectOrder,
	confirm func(context.Context, QualificationOrder) error,
) (QualificationOrder, error) {
	if r == nil || r.registry == nil || ctx == nil || !order.valid() || confirm == nil {
		return QualificationOrder{}, ErrInvalid
	}
	candidate, err := readQualificationOrder(ctx, r.registry, order)
	if err != nil {
		return QualificationOrder{}, err
	}
	if candidate.Frozen || candidate.Closed {
		return QualificationOrder{}, ErrDenied
	}
	if ctx.Err() != nil || confirm(ctx, candidate) != nil || ctx.Err() != nil {
		return QualificationOrder{}, ErrUnavailable
	}
	return candidate, nil
}

func readQualificationOrder(ctx context.Context, s *Store, order EffectOrder) (QualificationOrder, error) {
	if s.authorizeRead == nil {
		return QualificationOrder{}, ErrUnavailable
	}
	if err := s.authorize(order.Key); err != nil {
		return QualificationOrder{}, err
	}
	return transact(ctx, s, pgx.ReadOnly, func(tx pgx.Tx) (QualificationOrder, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return QualificationOrder{}, err
		}
		const query = `SELECT EXISTS (SELECT FROM iori_db_order.effect_plans WHERE ` + attemptPredicate + `),
			EXISTS (SELECT FROM iori_db_order.effect_closures WHERE ` + attemptPredicate + `)`
		result := QualificationOrder{Accepted: accepted}
		if err := tx.QueryRow(ctx, query, attemptArgs(accepted)...).Scan(&result.Frozen, &result.Closed); err != nil {
			return QualificationOrder{}, ErrUnavailable
		}
		return result, nil
	})
}

// ReadFrozenPlan returns the canonical descriptor snapshot for the exact
// order. The qualification login has no permission to change a plan.
func (r *QualificationReader) ReadFrozenPlan(ctx context.Context, order EffectOrder) (FrozenEffectPlan, error) {
	if r == nil || r.registry == nil || r.registry.authorizeRead == nil || ctx == nil || !order.valid() {
		return FrozenEffectPlan{}, ErrInvalid
	}
	s := r.registry
	if err := s.authorize(order.Key); err != nil {
		return FrozenEffectPlan{}, err
	}
	return transact(ctx, s, pgx.ReadOnly, func(tx pgx.Tx) (FrozenEffectPlan, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return FrozenEffectPlan{}, err
		}
		const query = `SELECT provider_plan_digest, plan, frozen_at FROM iori_db_order.qualification_frozen_plan($1,$2,$3,$4,$5,$6,$7,$8)`
		args := append(attemptArgs(accepted), accepted.DecisionID, accepted.Key.RequestID)
		return scanFrozenEffectPlan(tx.QueryRow(ctx, query, args...), accepted)
	})
}

const qualificationPolicy = `p.polname = 'scoped_qualification' AND p.polcmd = 'r'
	AND p.polroles = ARRAY[pg_catalog.to_regrole('iori_db_order_qualification')::oid] AND p.polwithcheck IS NULL`

type qualificationQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func checkQualificationRole(ctx context.Context, db qualificationQueryer, scope Scope) error {
	const query = `SELECT current_user = session_user
		AND pg_catalog.pg_has_role(session_user, 'iori_db_order_qualification', 'USAGE')
		AND pg_catalog.has_schema_privilege(session_user, 'iori_db_order', 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND iori_db_order.scope_matches($1,$2,$3,$4,$5)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS fn JOIN pg_catalog.pg_namespace AS ns ON ns.oid = fn.pronamespace
			WHERE ns.nspname = 'iori_db_order'
			AND NOT (fn.proname IN ('scope_matches','runtime_scope_matches','qualification_scope_matches')
				AND fn.proargtypes = '25 25 25 25 25'::pg_catalog.oidvector
				OR fn.proname = 'qualification_frozen_plan'
					AND fn.proargtypes = '25 25 25 25 25 2950 2950 25'::pg_catalog.oidvector)
			AND pg_catalog.has_function_privilege(session_user, fn.oid, 'EXECUTE'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner','pg_read_all_data','pg_write_all_data','pg_read_server_files',
					'pg_write_server_files','pg_execute_server_program','iori_db_order_runtime','iori_db_order_effect_runtime',
					'iori_db_order_metadata')
				OR pg_catalog.has_schema_privilege(role.oid, 'iori_db_order', 'CREATE')
				OR EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
					WHERE ns.nspname = 'iori_db_order' AND rel.relkind IN ('r','p','v','m','f')
					AND (role.oid = rel.relowner OR pg_catalog.has_table_privilege(role.oid, rel.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
						OR pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'INSERT, UPDATE, REFERENCES')
						OR (rel.relname NOT IN ('orders','effect_plans','effect_closures')
							AND pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'SELECT'))
						OR (rel.relname = 'orders' AND EXISTS (SELECT FROM pg_catalog.pg_attribute AS a
							WHERE a.attrelid = rel.oid AND a.attnum > 0 AND NOT a.attisdropped
							AND a.attname NOT IN ('installation_id','account_id','project_id','application_id','environment_id',
								'request_id','class','attempt_id','decision_id','controller_subject_id','assignment_generation',
								'spec_revision','spec_digest','targets_digest','evidence_digest','accepted_at')
							AND pg_catalog.has_column_privilege(role.oid, rel.oid, a.attnum, 'SELECT')))
						OR (rel.relname IN ('effect_plans','effect_closures') AND EXISTS (SELECT FROM pg_catalog.pg_attribute AS a
							WHERE a.attrelid = rel.oid AND a.attnum > 0 AND NOT a.attisdropped
							AND a.attname NOT IN ('installation_id','account_id','project_id','application_id','environment_id','attempt_id')
							AND pg_catalog.has_column_privilege(role.oid, rel.oid, a.attnum, 'SELECT')))))))
		AND (SELECT count(*) = 3 AND bool_and(r.relkind = 'r' AND r.relpersistence = 'p'
			AND r.relrowsecurity AND r.relforcerowsecurity
			AND (SELECT count(*) FILTER (WHERE ` + qualificationPolicy + ` AND p.polpermissive
				AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) =
					'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)') = 1
				FROM pg_catalog.pg_policy AS p WHERE p.polrelid = r.oid)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_policy AS p WHERE p.polrelid = r.oid
				AND NOT (` + qualificationPolicy + `)
				AND EXISTS (SELECT FROM pg_catalog.unnest(p.polroles) AS policy_role(oid)
					WHERE CASE WHEN policy_role.oid = 0 THEN true
						ELSE pg_catalog.pg_has_role(session_user, policy_role.oid, 'USAGE') END)))
			FROM pg_catalog.pg_class AS r JOIN pg_catalog.pg_namespace AS n ON n.oid = r.relnamespace
			WHERE n.nspname = 'iori_db_order' AND r.relname IN ('orders','effect_plans','effect_closures'))`
	var allowed bool
	if err := db.QueryRow(ctx, query, scopeArgs(scope)...).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}
