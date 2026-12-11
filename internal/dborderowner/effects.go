// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type EffectOperation string

const (
	CreateCluster       EffectOperation = "create_cluster"
	CreateDatabase      EffectOperation = "create_database"
	CreateMigrationRole EffectOperation = "create_migration_role"
	CreateRuntimeRole   EffectOperation = "create_runtime_role"
	CreateBinding       EffectOperation = "create_binding"
)

func (o EffectOperation) valid() bool {
	switch o {
	case CreateCluster, CreateDatabase, CreateMigrationRole, CreateRuntimeRole, CreateBinding:
		return true
	default:
		return false
	}
}

type EffectOrder struct {
	Key        Key
	AttemptID  string
	DecisionID string
}

// EffectIntent describes the exact native target and canonical operation body.
// The trusted webhook or broker derives these fields from the actual request
// and its authenticated principal independently of the permit envelope.
type EffectIntent struct {
	Order        EffectOrder
	Operation    EffectOperation
	TargetDigest string
	PlanDigest   string
	Principal    string
}

func (i EffectIntent) valid() bool {
	return i.Operation.valid() && workloaddelivery.ValidMaterialDigest(i.TargetDigest) &&
		workloaddelivery.ValidMaterialDigest(i.PlanDigest) && i.Principal != "" && len(i.Principal) <= 256 &&
		strings.IndexFunc(i.Principal, func(c rune) bool { return c < '!' || c > '~' }) == -1
}

type EffectPermit struct {
	ID        string
	Intent    EffectIntent
	ExpiresAt time.Time
}

type EffectRequest struct {
	Intent    EffectIntent
	RequestID string // UID assigned by Kubernetes admission or the installed Vault broker.
}

type EffectDispatch struct {
	Permit      EffectPermit
	RequestID   string
	ProofDigest string
	ConsumedAt  time.Time
}

type EffectDisposition string

const (
	EffectApplied  EffectDisposition = "applied"
	EffectRejected EffectDisposition = "rejected"
)

// EffectOutcome is the observation of the original native request. Definitive
// rejection requires independent evidence that an admitted request cannot later
// take effect. Timeout and resource absence alone do not establish rejection.
type EffectOutcome struct {
	Intent       EffectIntent
	PermitID     string
	RequestID    string
	Disposition  EffectDisposition
	NativeDigest string
}

type EffectResolution struct {
	Outcome     EffectOutcome
	ProofDigest string
	ResolvedAt  time.Time
}

type EffectRecord struct {
	Dispatch   EffectDispatch
	Resolution *EffectResolution
}

type EffectDrain struct {
	ClosedAt   time.Time
	Unresolved []EffectDispatch
}

func (d EffectDrain) Drained() bool { return !d.ClosedAt.IsZero() && len(d.Unresolved) == 0 }

// EffectVerifiers are separate installed authority roles. VerifyPermit checks
// a live, signed decision derived independently from the native request.
// VerifyOutcome corroborates physical evidence and VerifyClose authorizes a
// provider operator to close the exact accepted order.
type EffectVerifiers struct {
	MaxPermitLifetime time.Duration
	VerifyPermit      func(context.Context, EffectPermit, []byte) (bool, error)
	VerifyOutcome     func(context.Context, EffectOutcome, []byte) (bool, error)
	VerifyClose       func(context.Context, EffectOrder, []byte) (bool, error)
}

type EffectFence struct {
	store     *Store
	verifiers EffectVerifiers
}

// OpenEffectFence requires effects.sql and the additional effect runtime role.
// Callers in other processes use a scoped Store with ordinary registry rights.
func OpenEffectFence(ctx context.Context, registry *Store, verifiers EffectVerifiers) (*EffectFence, error) {
	if registry == nil || verifiers.MaxPermitLifetime <= 0 || verifiers.VerifyPermit == nil ||
		verifiers.VerifyOutcome == nil || verifiers.VerifyClose == nil {
		return nil, ErrInvalid
	}
	const query = `SELECT pg_catalog.pg_has_role(session_user, 'iori_db_order_effect_runtime', 'USAGE')
		AND (SELECT count(*) = 3 AND bool_and(r.relkind = 'r' AND r.relpersistence = 'p'
			AND r.relrowsecurity AND r.relforcerowsecurity
			AND pg_catalog.has_table_privilege(session_user, r.oid, 'SELECT')
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
				WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
				AND (role.oid = r.relowner OR pg_catalog.has_table_privilege(role.oid, r.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
					OR pg_catalog.has_any_column_privilege(role.oid, r.oid, 'UPDATE')))
			AND (SELECT count(*) = 1 AND bool_and(p.polname = 'scoped_runtime' AND p.polcmd = '*' AND p.polpermissive
				AND p.polroles = ARRAY[('iori_db_order_effect_runtime'::pg_catalog.regrole)::oid]
				AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) =
					'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)'
				AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) = pg_catalog.pg_get_expr(p.polqual, p.polrelid))
				FROM pg_catalog.pg_policy AS p WHERE p.polrelid = r.oid))
			FROM pg_catalog.pg_class AS r JOIN pg_catalog.pg_namespace AS n ON n.oid = r.relnamespace
			WHERE n.nspname = 'iori_db_order' AND r.relname IN ('effect_dispatches','effect_resolutions','effect_closures'))`
	var allowed bool
	if err := registry.pool.QueryRow(ctx, query).Scan(&allowed); err != nil || !allowed || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return &EffectFence{store: registry, verifiers: verifiers}, nil
}

// Consume spends the exact permit at the physical request boundary. Only a
// successful, WAL-confirmed result permits that request to continue. A repeat
// cannot spend the same permit or send a second request for the operation.
func (f *EffectFence) Consume(ctx context.Context, permit EffectPermit, request EffectRequest, proof []byte) (EffectDispatch, error) {
	order := permit.Intent.Order
	if err := f.authorize(order); err != nil {
		return EffectDispatch{}, err
	}
	if !permit.Intent.valid() || !jwsv1.ValidJTI(permit.ID) || !jwsv1.ValidJTI(request.RequestID) || !validTime(permit.ExpiresAt) ||
		!permit.ExpiresAt.Equal(permit.ExpiresAt.Truncate(time.Microsecond)) {
		return EffectDispatch{}, ErrInvalid
	}
	now := time.Now()
	if permit.Intent != request.Intent || !now.Before(permit.ExpiresAt) || permit.ExpiresAt.After(now.Add(f.verifiers.MaxPermitLifetime)) {
		return EffectDispatch{}, ErrDenied
	}
	evidence, err := verifyEvidence(ctx, proof, func(evidence []byte) (bool, error) {
		return f.verifiers.VerifyPermit(ctx, permit, evidence)
	})
	if err != nil {
		return EffectDispatch{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, permit.ExpiresAt)
	defer cancel()
	dispatch, err := transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (EffectDispatch, error) {
		accepted, err := lockEffectOrder(ctx, tx, order)
		if err != nil {
			return EffectDispatch{}, err
		}
		closed, err := effectClosedAt(ctx, tx, accepted)
		if err != nil {
			return EffectDispatch{}, err
		}
		if !closed.IsZero() || !time.Now().Before(permit.ExpiresAt) {
			return EffectDispatch{}, ErrDenied
		}
		const insert = `INSERT INTO iori_db_order.effect_dispatches (` + scopeColumns + `, attempt_id, operation,
			target_digest, plan_digest, principal, permit_id, request_id, expires_at, proof_digest)
			SELECT $1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9,$10,$11::text::uuid,$12::text::uuid,$13::timestamptz,$14
			WHERE pg_catalog.clock_timestamp() < $13::timestamptz ON CONFLICT DO NOTHING RETURNING consumed_at`
		args := append(attemptArgs(accepted), string(permit.Intent.Operation), permit.Intent.TargetDigest, permit.Intent.PlanDigest,
			permit.Intent.Principal, permit.ID, request.RequestID, permit.ExpiresAt.UTC(), evidence)
		dispatch := EffectDispatch{Permit: permit, RequestID: request.RequestID, ProofDigest: evidence}
		err = tx.QueryRow(ctx, insert, args...).Scan(&dispatch.ConsumedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return EffectDispatch{}, ErrConflict
		}
		if err != nil || !validTime(dispatch.ConsumedAt) || !dispatch.ConsumedAt.Before(permit.ExpiresAt) {
			return EffectDispatch{}, ErrUnavailable
		}
		dispatch.ConsumedAt = dispatch.ConsumedAt.UTC()
		return dispatch, nil
	})
	if err != nil {
		return EffectDispatch{}, err
	}
	if ctx.Err() != nil || !time.Now().Before(permit.ExpiresAt) {
		return EffectDispatch{}, ErrUnavailable
	}
	return dispatch, nil
}

// Resolve attaches independently verified evidence to the one spent request.
// A closing or closed gate still permits reconciliation of admitted requests.
func (f *EffectFence) Resolve(ctx context.Context, outcome EffectOutcome, proof []byte) (EffectResolution, error) {
	order := outcome.Intent.Order
	if err := f.authorize(order); err != nil {
		return EffectResolution{}, err
	}
	if !outcome.Intent.valid() || !jwsv1.ValidJTI(outcome.PermitID) || !jwsv1.ValidJTI(outcome.RequestID) ||
		!workloaddelivery.ValidMaterialDigest(outcome.NativeDigest) ||
		(outcome.Disposition != EffectApplied && outcome.Disposition != EffectRejected) {
		return EffectResolution{}, ErrInvalid
	}
	evidence, err := verifyEvidence(ctx, proof, func(evidence []byte) (bool, error) {
		return f.verifiers.VerifyOutcome(ctx, outcome, evidence)
	})
	if err != nil {
		return EffectResolution{}, err
	}
	return transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (EffectResolution, error) {
		accepted, err := lockEffectOrder(ctx, tx, order)
		if err != nil {
			return EffectResolution{}, err
		}
		dispatch, err := readEffectDispatch(ctx, tx, accepted, outcome.Intent.Operation)
		if err != nil {
			return EffectResolution{}, err
		}
		if dispatch.Permit.Intent != outcome.Intent || dispatch.Permit.ID != outcome.PermitID || dispatch.RequestID != outcome.RequestID {
			return EffectResolution{}, ErrDenied
		}
		const insert = `INSERT INTO iori_db_order.effect_resolutions (` + scopeColumns + `, attempt_id, operation,
			disposition, native_digest, proof_digest)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9,$10) ON CONFLICT DO NOTHING`
		args := append(attemptArgs(accepted), string(outcome.Intent.Operation), string(outcome.Disposition), outcome.NativeDigest, evidence)
		if _, err := tx.Exec(ctx, insert, args...); err != nil {
			return EffectResolution{}, err
		}
		result, err := readEffectResolution(ctx, tx, accepted, dispatch)
		if err != nil || result == nil {
			return EffectResolution{}, ErrUnavailable
		}
		if result.Outcome != outcome {
			return EffectResolution{}, ErrConflict
		}
		return *result, nil
	})
}

// Close rejects every future dispatch and returns the unresolved admitted
// requests. The provider can acknowledge a closed-and-drained fence when
// Drained is true. Closing an order is permanent.
func (f *EffectFence) Close(ctx context.Context, order EffectOrder, proof []byte) (EffectDrain, error) {
	if err := f.authorize(order); err != nil {
		return EffectDrain{}, err
	}
	evidence, err := verifyEvidence(ctx, proof, func(evidence []byte) (bool, error) {
		return f.verifiers.VerifyClose(ctx, order, evidence)
	})
	if err != nil {
		return EffectDrain{}, err
	}
	return transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (EffectDrain, error) {
		accepted, err := lockEffectOrder(ctx, tx, order)
		if err != nil {
			return EffectDrain{}, err
		}
		const insert = `INSERT INTO iori_db_order.effect_closures (` + scopeColumns + `, attempt_id, proof_digest)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7) ON CONFLICT DO NOTHING`
		if _, err := tx.Exec(ctx, insert, append(attemptArgs(accepted), evidence)...); err != nil {
			return EffectDrain{}, err
		}
		return readEffectDrain(ctx, tx, accepted)
	})
}

func (f *EffectFence) Drain(ctx context.Context, order EffectOrder) (EffectDrain, error) {
	if err := f.authorize(order); err != nil {
		return EffectDrain{}, err
	}
	return transact(ctx, f.store, pgx.ReadOnly, func(tx pgx.Tx) (EffectDrain, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return EffectDrain{}, err
		}
		return readEffectDrain(ctx, tx, accepted)
	})
}

// Find is a read-only recovery of the exact historical dispatch and resolution.
func (f *EffectFence) Find(ctx context.Context, order EffectOrder, operation EffectOperation) (EffectRecord, error) {
	if err := f.authorize(order); err != nil {
		return EffectRecord{}, err
	}
	if !operation.valid() {
		return EffectRecord{}, ErrInvalid
	}
	return transact(ctx, f.store, pgx.ReadOnly, func(tx pgx.Tx) (EffectRecord, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return EffectRecord{}, err
		}
		dispatch, err := readEffectDispatch(ctx, tx, accepted, operation)
		if err != nil {
			return EffectRecord{}, err
		}
		resolution, err := readEffectResolution(ctx, tx, accepted, dispatch)
		return EffectRecord{Dispatch: dispatch, Resolution: resolution}, err
	})
}

func (f *EffectFence) authorize(order EffectOrder) error {
	if err := f.store.authorize(order.Key); err != nil {
		return err
	}
	if !jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return ErrInvalid
	}
	return nil
}

func findEffectOrder(ctx context.Context, tx pgx.Tx, order EffectOrder) (AcceptedOrder, error) {
	accepted, err := matchingAdmission(ctx, tx, order.Key, order.AttemptID)
	if err != nil {
		return AcceptedOrder{}, err
	}
	if accepted.DecisionID != order.DecisionID {
		return AcceptedOrder{}, ErrDenied
	}
	return *accepted, nil
}

func lockEffectOrder(ctx context.Context, tx pgx.Tx, order EffectOrder) (AcceptedOrder, error) {
	a := order.Key.Scope.Address
	key := strings.Join([]string{"iori/database-effect-fence/v1", order.Key.Scope.InstallationID, a.AccountID,
		a.ProjectID, a.ApplicationID, a.EnvironmentID, order.Key.RequestID}, "\x00")
	const lock = `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))`
	if _, err := tx.Exec(ctx, lock, digest([]byte(key))); err != nil {
		return AcceptedOrder{}, err
	}
	return findEffectOrder(ctx, tx, order)
}

const effectPredicate = attemptPredicate + ` AND operation = $7`

func readEffectDispatch(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, op EffectOperation) (EffectDispatch, error) {
	const query = `SELECT target_digest, plan_digest, principal, permit_id::text, request_id::text, expires_at, proof_digest, consumed_at
		FROM iori_db_order.effect_dispatches WHERE ` + effectPredicate
	var dispatch EffectDispatch
	dispatch.Permit.Intent.Order = EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	dispatch.Permit.Intent.Operation = op
	intent := &dispatch.Permit.Intent
	err := tx.QueryRow(ctx, query, append(attemptArgs(accepted), string(op))...).Scan(&intent.TargetDigest, &intent.PlanDigest,
		&intent.Principal, &dispatch.Permit.ID, &dispatch.RequestID, &dispatch.Permit.ExpiresAt, &dispatch.ProofDigest, &dispatch.ConsumedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return EffectDispatch{}, ErrNotFound
	}
	if err != nil || !intent.valid() || !jwsv1.ValidJTI(dispatch.Permit.ID) || !jwsv1.ValidJTI(dispatch.RequestID) ||
		!validTime(dispatch.ConsumedAt) || !validTime(dispatch.Permit.ExpiresAt) || !dispatch.ConsumedAt.Before(dispatch.Permit.ExpiresAt) ||
		!workloaddelivery.ValidMaterialDigest(dispatch.ProofDigest) {
		return EffectDispatch{}, ErrUnavailable
	}
	dispatch.ConsumedAt, dispatch.Permit.ExpiresAt = dispatch.ConsumedAt.UTC(), dispatch.Permit.ExpiresAt.UTC()
	return dispatch, nil
}

func readEffectResolution(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, dispatch EffectDispatch) (*EffectResolution, error) {
	const query = `SELECT disposition, native_digest, proof_digest, resolved_at
		FROM iori_db_order.effect_resolutions WHERE ` + effectPredicate
	resolution := EffectResolution{Outcome: EffectOutcome{Intent: dispatch.Permit.Intent, PermitID: dispatch.Permit.ID, RequestID: dispatch.RequestID}}
	var disposition string
	err := tx.QueryRow(ctx, query, append(attemptArgs(accepted), string(dispatch.Permit.Intent.Operation))...).Scan(&disposition,
		&resolution.Outcome.NativeDigest, &resolution.ProofDigest, &resolution.ResolvedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	resolution.Outcome.Disposition = EffectDisposition(disposition)
	if err != nil || (resolution.Outcome.Disposition != EffectApplied && resolution.Outcome.Disposition != EffectRejected) ||
		!validTime(resolution.ResolvedAt) || resolution.ResolvedAt.Before(dispatch.ConsumedAt) ||
		!workloaddelivery.ValidMaterialDigest(resolution.ProofDigest) || !workloaddelivery.ValidMaterialDigest(resolution.Outcome.NativeDigest) {
		return nil, ErrUnavailable
	}
	resolution.ResolvedAt = resolution.ResolvedAt.UTC()
	return &resolution, nil
}

func effectClosedAt(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (time.Time, error) {
	const query = `SELECT closed_at, proof_digest FROM iori_db_order.effect_closures WHERE ` + attemptPredicate
	var closed time.Time
	var proof string
	err := tx.QueryRow(ctx, query, attemptArgs(accepted)...).Scan(&closed, &proof)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil || !validTime(closed) || !workloaddelivery.ValidMaterialDigest(proof) {
		return time.Time{}, ErrUnavailable
	}
	return closed.UTC(), nil
}

func readEffectDrain(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (EffectDrain, error) {
	closed, err := effectClosedAt(ctx, tx, accepted)
	if err != nil {
		return EffectDrain{}, err
	}
	drain := EffectDrain{ClosedAt: closed}
	for _, op := range []EffectOperation{CreateCluster, CreateMigrationRole, CreateRuntimeRole, CreateDatabase, CreateBinding} {
		dispatch, err := readEffectDispatch(ctx, tx, accepted, op)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return EffectDrain{}, err
		}
		resolution, err := readEffectResolution(ctx, tx, accepted, dispatch)
		if err != nil {
			return EffectDrain{}, err
		}
		if resolution == nil {
			drain.Unresolved = append(drain.Unresolved, dispatch)
		}
	}
	return drain, nil
}
