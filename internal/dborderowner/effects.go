// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gowebpki/jcs"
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

var effectOperations = [...]EffectOperation{CreateCluster, CreateMigrationRole, CreateRuntimeRole, CreateDatabase, CreateBinding}

const maxEffectPlanBytes = 8192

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

func (o EffectOrder) valid() bool {
	return o.Key.Scope.valid() && requestIDPattern.MatchString(o.Key.RequestID) &&
		jwsv1.ValidJTI(o.AttemptID) && jwsv1.ValidJTI(o.DecisionID)
}

// EffectDescriptor pins one physical operation's canonical target and request
// digests and the authenticated principal identity registered at the provider.
type EffectDescriptor struct {
	Operation    EffectOperation
	TargetDigest string
	PlanDigest   string
	Principal    string
	PrincipalUID string
}

func (d EffectDescriptor) valid() bool {
	return d.Operation.valid() && workloaddelivery.ValidMaterialDigest(d.TargetDigest) &&
		workloaddelivery.ValidMaterialDigest(d.PlanDigest) && jwsv1.ValidJTI(d.PrincipalUID) &&
		d.Principal != "" && len(d.Principal) <= 256 && strings.IndexFunc(d.Principal, func(c rune) bool { return c < '!' || c > '~' }) == -1
}

// EffectPlan is the provider's exact five-operation plan for one admitted order.
// Descriptors carry digests and identities only.
type EffectPlan struct {
	Order      EffectOrder
	Operations []EffectDescriptor
}

type FrozenEffectPlan struct {
	Plan     EffectPlan
	Digest   string
	FrozenAt time.Time
}

// CanonicalEffectPlanDigest gives permit issuers the stable digest of the whole
// plan. Reordering the same five descriptors preserves the digest.
func CanonicalEffectPlanDigest(plan EffectPlan) (string, error) {
	_, _, digest, err := canonicalEffectPlan(plan)
	return digest, err
}

func canonicalEffectPlan(plan EffectPlan) (EffectPlan, []byte, string, error) {
	if !plan.Order.valid() || len(plan.Operations) != len(effectOperations) {
		return EffectPlan{}, nil, "", ErrInvalid
	}
	plan.Operations = slices.Clone(plan.Operations)
	slices.SortFunc(plan.Operations, func(a, b EffectDescriptor) int { return cmp.Compare(a.Operation, b.Operation) })
	for i, operation := range plan.Operations {
		if !operation.valid() || (i > 0 && operation.Operation == plan.Operations[i-1].Operation) {
			return EffectPlan{}, nil, "", ErrInvalid
		}
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return EffectPlan{}, nil, "", ErrInvalid
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil || len(canonical) > maxEffectPlanBytes {
		return EffectPlan{}, nil, "", ErrInvalid
	}
	return plan, canonical, digest(append([]byte("iori/database-provider-effect-plan/v1\x00"), canonical...)), nil
}

func (p EffectPlan) matches(intent EffectIntent) bool {
	return p.Order == intent.Order && slices.Contains(p.Operations, intent.descriptor())
}

// EffectIntent describes the exact native target and canonical operation body.
// The trusted webhook or broker derives these fields from the actual request
// and its authenticated principal independently of the permit envelope.
type EffectIntent struct {
	Order              EffectOrder
	Operation          EffectOperation
	ProviderPlanDigest string
	TargetDigest       string
	PlanDigest         string
	Principal          string
	PrincipalUID       string
	// BindingPayloadDigest commits to the final credential-bearing request.
	// The frozen descriptor pins the binding template before CNPG runs.
	BindingPayloadDigest string
}

func (i EffectIntent) valid() bool {
	if !workloaddelivery.ValidMaterialDigest(i.ProviderPlanDigest) || !i.descriptor().valid() {
		return false
	}
	if i.Operation == CreateBinding {
		return workloaddelivery.ValidMaterialDigest(i.BindingPayloadDigest)
	}
	return i.BindingPayloadDigest == ""
}

func (i EffectIntent) descriptor() EffectDescriptor {
	return EffectDescriptor{Operation: i.Operation, TargetDigest: i.TargetDigest, PlanDigest: i.PlanDigest,
		Principal: i.Principal, PrincipalUID: i.PrincipalUID}
}

type EffectPermit struct {
	ID            string
	RequestID     string
	CNPGAttemptID string `json:",omitempty"`
	Intent        EffectIntent
	ExpiresAt     time.Time
}

type EffectRequest struct {
	Intent        EffectIntent
	RequestID     string // UID assigned by Kubernetes admission or the installed Vault broker.
	CNPGAttemptID string `json:",omitempty"`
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
	Intent                  EffectIntent
	PermitID                string
	RequestID               string
	Disposition             EffectDisposition
	NativeDigest            string
	PublishedMaterialDigest string `json:",omitempty"`
}

func (o EffectOutcome) validPublishedMaterial() bool {
	return o.PublishedMaterialDigest == "" || (o.Intent.Operation == CreateBinding && o.Disposition == EffectApplied &&
		workloaddelivery.ValidMaterialDigest(o.PublishedMaterialDigest))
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
	// CurrentPlan derives the exact native plan from independently enrolled
	// provider configuration, including current namespace and principal UIDs.
	// It does not take configuration from the permit or request body.
	CurrentPlan  func(context.Context, EffectOrder) (EffectPlan, error)
	VerifyPermit func(context.Context, EffectPermit, []byte) (bool, error)
	// VerifyBindingIssuance authenticates the credential authority's exact,
	// redacted issuance record. An installation without it can read history.
	VerifyBindingIssuance func(context.Context, BindingIssuance, []byte) (bool, error)
	VerifyOutcome         func(context.Context, EffectOutcome, []byte) (ProofVerification, error)
	VerifyClose           func(context.Context, EffectOrder, []byte) (ProofVerification, error)
}

type EffectFence struct {
	store     *Store
	verifiers EffectVerifiers
}

// OpenEffectFence requires effects.sql and the additional effect runtime role.
// Callers in other processes use a scoped Store with ordinary registry rights.
func OpenEffectFence(ctx context.Context, registry *Store, verifiers EffectVerifiers) (*EffectFence, error) {
	if registry == nil || verifiers.MaxPermitLifetime <= 0 || verifiers.CurrentPlan == nil || verifiers.VerifyPermit == nil ||
		verifiers.VerifyOutcome == nil || verifiers.VerifyClose == nil {
		return nil, ErrInvalid
	}
	if err := checkEffectFenceRole(ctx, registry.pool); err != nil {
		return nil, err
	}
	return &EffectFence{store: registry, verifiers: verifiers}, nil
}

func checkEffectFenceRole(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	const query = `SELECT pg_catalog.pg_has_role(session_user, 'iori_db_order_effect_runtime', 'USAGE')
		AND (SELECT count(*) = 8 AND bool_and(r.relkind = 'r' AND r.relpersistence = 'p'
			AND r.relrowsecurity AND r.relforcerowsecurity
			AND pg_catalog.has_table_privilege(session_user, r.oid, 'SELECT')
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
				WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
				AND (role.oid = r.relowner OR pg_catalog.has_table_privilege(role.oid, r.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
					OR pg_catalog.has_any_column_privilege(role.oid, r.oid, 'UPDATE')))
			AND (SELECT count(*) FILTER (WHERE p.polname <> 'scoped_qualification') = 1
				AND bool_and(p.polpermissive
					AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) =
						'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)'
					AND ((p.polname = 'scoped_runtime' AND p.polcmd = '*'
						AND p.polroles = ARRAY[('iori_db_order_effect_runtime'::pg_catalog.regrole)::oid]
						AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) = pg_catalog.pg_get_expr(p.polqual, p.polrelid))
						OR (r.relname IN ('effect_plans','effect_closures') AND (` + qualificationPolicy + `))))
				FROM pg_catalog.pg_policy AS p WHERE p.polrelid = r.oid)
			AND NOT EXISTS (
					SELECT FROM (VALUES
						('effect_binding_claims', 'u', ARRAY['installation_id','request_id']),
						('effect_binding_claims', 'u', ARRAY['installation_id','permit_id']),
						('effect_cnpg_create_claims', 'u', ARRAY['installation_id','cnpg_attempt_id']),
						('effect_cnpg_create_claims', 'p', ARRAY['installation_id','account_id','project_id','application_id','environment_id','attempt_id','operation','generation']),
						('effect_cnpg_create_retirements', 'p', ARRAY['installation_id','account_id','project_id','application_id','environment_id','attempt_id','operation','generation'])
					) AS required(relation, kind, columns)
					WHERE required.relation = r.relname::text AND NOT EXISTS (
						SELECT FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid
						WHERE c.conrelid = r.oid AND c.contype::text = required.kind AND c.convalidated AND c.conenforced AND NOT c.condeferrable
						AND i.indrelid = r.oid AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
						AND i.indpred IS NULL AND i.indexprs IS NULL
						AND ARRAY(SELECT a.attname::text FROM pg_catalog.unnest(c.conkey) WITH ORDINALITY AS k(attnum, position)
							JOIN pg_catalog.pg_attribute AS a ON a.attrelid = r.oid AND a.attnum = k.attnum
							ORDER BY k.position) = required.columns
					)))
			FROM pg_catalog.pg_class AS r JOIN pg_catalog.pg_namespace AS n ON n.oid = r.relnamespace
			WHERE n.nspname = 'iori_db_order' AND r.relname IN ('effect_plans','effect_dispatches','effect_resolutions',
				'effect_closures','effect_binding_claims','effect_binding_issuances','effect_cnpg_create_claims','effect_cnpg_create_retirements'))`
	var allowed bool
	if err := db.QueryRow(ctx, query).Scan(&allowed); err != nil || !allowed || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// FreezePlan records the currently enrolled provider plan for the exact
// accepted order. Operator rotation can close the order, but cannot replace
// its plan or implicitly move a remaining effect to a new physical slot.
func (f *EffectFence) FreezePlan(ctx context.Context, order EffectOrder) (FrozenEffectPlan, error) {
	if err := f.authorize(order); err != nil {
		return FrozenEffectPlan{}, err
	}
	_, canonical, fingerprint, err := f.currentEffectPlan(ctx, order)
	if err != nil {
		return FrozenEffectPlan{}, err
	}
	return transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (FrozenEffectPlan, error) {
		accepted, err := lockEffectOrder(ctx, tx, order)
		if err != nil {
			return FrozenEffectPlan{}, err
		}
		closed, err := effectClosedAt(ctx, tx, accepted)
		if err != nil {
			return FrozenEffectPlan{}, err
		}
		if !closed.IsZero() {
			return FrozenEffectPlan{}, ErrDenied
		}
		const insert = `INSERT INTO iori_db_order.effect_plans (` + scopeColumns + `, attempt_id, provider_plan_digest, plan)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8) ON CONFLICT DO NOTHING`
		if _, err := tx.Exec(ctx, insert, append(attemptArgs(accepted), fingerprint, canonical)...); err != nil {
			return FrozenEffectPlan{}, err
		}
		frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
		if err != nil {
			return FrozenEffectPlan{}, err
		}
		if frozen.Digest != fingerprint {
			return FrozenEffectPlan{}, ErrConflict
		}
		return frozen, nil
	})
}

// FindFrozenPlan reads the original WAL-confirmed plan for native outcome
// recovery. It remains available after closure and provider rotation.
func (f *EffectFence) FindFrozenPlan(ctx context.Context, order EffectOrder) (FrozenEffectPlan, error) {
	if err := f.authorize(order); err != nil {
		return FrozenEffectPlan{}, err
	}
	return transact(ctx, f.store, pgx.ReadOnly, func(tx pgx.Tx) (FrozenEffectPlan, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return FrozenEffectPlan{}, err
		}
		return readFrozenEffectPlan(ctx, tx, accepted)
	})
}

// Consume spends the exact permit at the physical request boundary. Only a
// successful, WAL-confirmed result permits that request to continue. A repeat
// cannot spend the same permit or send a second request for the operation.
func (f *EffectFence) Consume(ctx context.Context, permit EffectPermit, request EffectRequest, proof []byte) (EffectDispatch, error) {
	order := permit.Intent.Order
	if err := f.validateEffectPermit(permit, request); err != nil {
		return EffectDispatch{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, permit.ExpiresAt)
	defer cancel()
	fingerprint, evidence, err := f.verifyEffectPermit(ctx, permit, proof)
	if err != nil {
		return EffectDispatch{}, err
	}
	deadline := permit.ExpiresAt
	dispatch, err := transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (EffectDispatch, error) {
		accepted, err := lockEffectOrder(ctx, tx, order)
		if err != nil {
			return EffectDispatch{}, err
		}
		if !time.Now().Before(permit.ExpiresAt) {
			return EffectDispatch{}, ErrDenied
		}
		frozen, err := openEffectPlan(ctx, tx, accepted, permit.Intent, fingerprint)
		if err != nil {
			return EffectDispatch{}, err
		}
		var issuance bindingIssuanceRecord
		if permit.Intent.Operation == CreateBinding {
			if err := f.bindingPrerequisites(ctx, tx, accepted); err != nil {
				return EffectDispatch{}, err
			}
			if err := bindingUndispatched(ctx, tx, accepted); err != nil {
				return EffectDispatch{}, err
			}
			issuance, err = f.store.readBindingIssuance(ctx, tx, accepted, frozen, request.RequestID)
			if err != nil {
				return EffectDispatch{}, err
			}
			if !issuance.matches(permit, evidence) || !time.Now().Before(issuance.ExpiresAt) {
				return EffectDispatch{}, ErrDenied
			}
			if issuance.ExpiresAt.Before(deadline) {
				deadline = issuance.ExpiresAt
			}
		} else if err := confirmReservedCNPGCreate(ctx, tx, accepted, frozen, request); err != nil {
			return EffectDispatch{}, err
		}
		const insert = `INSERT INTO iori_db_order.effect_dispatches (` + scopeColumns + `, attempt_id, operation,
			provider_plan_digest, target_digest, plan_digest, principal, principal_uid, permit_id, request_id, expires_at, proof_digest,
			binding_payload_digest, cnpg_attempt_id)
			SELECT $1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9,$10,$11,$12::text::uuid,$13::text::uuid,$14::text::uuid,$15::timestamptz,$16,$17,
				NULLIF($18::text,'')::uuid
			WHERE pg_catalog.clock_timestamp() < $19::timestamptz ON CONFLICT DO NOTHING RETURNING consumed_at`
		args := append(attemptArgs(accepted), string(permit.Intent.Operation), fingerprint, permit.Intent.TargetDigest,
			permit.Intent.PlanDigest, permit.Intent.Principal, permit.Intent.PrincipalUID, permit.ID, request.RequestID, permit.ExpiresAt.UTC(), evidence,
			permit.Intent.BindingPayloadDigest, permit.CNPGAttemptID, deadline.UTC())
		dispatch := EffectDispatch{Permit: permit, RequestID: request.RequestID, ProofDigest: evidence}
		err = tx.QueryRow(ctx, insert, args...).Scan(&dispatch.ConsumedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return EffectDispatch{}, ErrConflict
		}
		if err != nil || !validTime(dispatch.ConsumedAt) || !dispatch.ConsumedAt.Before(deadline) ||
			(permit.Intent.Operation == CreateBinding && !issuance.usableAt(dispatch.ConsumedAt)) {
			return EffectDispatch{}, ErrUnavailable
		}
		dispatch.ConsumedAt = dispatch.ConsumedAt.UTC()
		return dispatch, nil
	})
	if err != nil {
		return EffectDispatch{}, err
	}
	_, _, after, err := f.currentEffectPlan(ctx, order)
	if err != nil {
		return EffectDispatch{}, err
	}
	if after != fingerprint {
		return EffectDispatch{}, ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return EffectDispatch{}, ErrUnavailable
	}
	return dispatch, nil
}

func (f *EffectFence) validateEffectPermit(permit EffectPermit, request EffectRequest) error {
	if err := f.authorize(permit.Intent.Order); err != nil {
		return err
	}
	if !permit.Intent.valid() || !jwsv1.ValidJTI(permit.ID) || !jwsv1.ValidJTI(request.RequestID) ||
		!permit.Intent.Operation.validCNPGAttemptID(permit.CNPGAttemptID) || !validTime(permit.ExpiresAt) ||
		!permit.ExpiresAt.Equal(permit.ExpiresAt.Truncate(time.Microsecond)) {
		return ErrInvalid
	}
	now := time.Now()
	if permit.RequestID != request.RequestID || permit.CNPGAttemptID != request.CNPGAttemptID || permit.Intent != request.Intent || !now.Before(permit.ExpiresAt) ||
		permit.ExpiresAt.After(now.Add(f.verifiers.MaxPermitLifetime)) {
		return ErrDenied
	}
	return nil
}

func (f *EffectFence) verifyEffectPermit(ctx context.Context, permit EffectPermit, proof []byte) (string, string, error) {
	current, _, fingerprint, err := f.currentEffectPlan(ctx, permit.Intent.Order)
	if err != nil {
		return "", "", err
	}
	if fingerprint != permit.Intent.ProviderPlanDigest || !current.matches(permit.Intent) {
		return "", "", ErrDenied
	}
	evidence, err := verifyEvidence(ctx, proof, func(proof []byte) (bool, error) {
		return f.verifiers.VerifyPermit(ctx, permit, proof)
	})
	return fingerprint, evidence, err
}

func (f *EffectFence) currentEffectPlan(ctx context.Context, order EffectOrder) (EffectPlan, []byte, string, error) {
	if ctx.Err() != nil {
		return EffectPlan{}, nil, "", ErrUnavailable
	}
	plan, err := f.verifiers.CurrentPlan(ctx, order)
	if err != nil || ctx.Err() != nil {
		if errors.Is(err, ErrDenied) && ctx.Err() == nil {
			return EffectPlan{}, nil, "", ErrDenied
		}
		return EffectPlan{}, nil, "", ErrUnavailable
	}
	if plan.Order != order {
		return EffectPlan{}, nil, "", ErrDenied
	}
	return canonicalEffectPlan(plan)
}

// Resolve attaches independently verified evidence to the one spent request.
// A closing or closed gate still permits reconciliation of admitted requests.
func (f *EffectFence) Resolve(ctx context.Context, outcome EffectOutcome, proof []byte) (EffectResolution, error) {
	order := outcome.Intent.Order
	if err := f.authorize(order); err != nil {
		return EffectResolution{}, err
	}
	if !outcome.Intent.valid() || !jwsv1.ValidJTI(outcome.PermitID) || !jwsv1.ValidJTI(outcome.RequestID) ||
		!workloaddelivery.ValidMaterialDigest(outcome.NativeDigest) || !outcome.validPublishedMaterial() ||
		(outcome.Disposition != EffectApplied && outcome.Disposition != EffectRejected) {
		return EffectResolution{}, ErrInvalid
	}
	evidence, deadline, err := verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return f.verifiers.VerifyOutcome(ctx, outcome, evidence)
	})
	if err != nil {
		return EffectResolution{}, err
	}
	return transactWithProof(ctx, f.store, deadline, func(ctx context.Context, tx pgx.Tx) (EffectResolution, error) {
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
			disposition, native_digest, proof_digest, published_material_digest)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9,$10,NULLIF($11,'')) ON CONFLICT DO NOTHING`
		args := append(attemptArgs(accepted), string(outcome.Intent.Operation), string(outcome.Disposition), outcome.NativeDigest, evidence, outcome.PublishedMaterialDigest)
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
	evidence, deadline, err := verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return f.verifiers.VerifyClose(ctx, order, evidence)
	})
	if err != nil {
		return EffectDrain{}, err
	}
	return transactWithProof(ctx, f.store, deadline, func(ctx context.Context, tx pgx.Tx) (EffectDrain, error) {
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
	if !order.valid() {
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

func readFrozenEffectPlan(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (FrozenEffectPlan, error) {
	const query = `SELECT provider_plan_digest, plan, frozen_at FROM iori_db_order.effect_plans WHERE ` + attemptPredicate
	return scanFrozenEffectPlan(tx.QueryRow(ctx, query, attemptArgs(accepted)...), accepted)
}

func scanFrozenEffectPlan(row pgx.Row, accepted AcceptedOrder) (FrozenEffectPlan, error) {
	var frozen FrozenEffectPlan
	var payload []byte
	err := row.Scan(&frozen.Digest, &payload, &frozen.FrozenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return FrozenEffectPlan{}, ErrNotFound
	}
	if err != nil || !validTime(frozen.FrozenAt) || frozen.FrozenAt.Before(accepted.AcceptedAt) ||
		len(payload) > maxEffectPlanBytes || json.Unmarshal(payload, &frozen.Plan) != nil ||
		frozen.Plan.Order != (EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}) {
		return FrozenEffectPlan{}, ErrUnavailable
	}
	canonical, encoded, digest, err := canonicalEffectPlan(frozen.Plan)
	if err != nil || !bytes.Equal(payload, encoded) || digest != frozen.Digest {
		return FrozenEffectPlan{}, ErrUnavailable
	}
	frozen.Plan, frozen.FrozenAt = canonical, frozen.FrozenAt.UTC()
	return frozen, nil
}

func readEffectDispatch(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, op EffectOperation) (EffectDispatch, error) {
	const query = `SELECT provider_plan_digest, target_digest, plan_digest, principal, principal_uid::text,
		permit_id::text, request_id::text, expires_at, proof_digest, consumed_at, binding_payload_digest, COALESCE(cnpg_attempt_id::text,'')
		FROM iori_db_order.effect_dispatches WHERE ` + effectPredicate
	var dispatch EffectDispatch
	dispatch.Permit.Intent.Order = EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	dispatch.Permit.Intent.Operation = op
	intent := &dispatch.Permit.Intent
	err := tx.QueryRow(ctx, query, append(attemptArgs(accepted), string(op))...).Scan(&intent.ProviderPlanDigest, &intent.TargetDigest, &intent.PlanDigest,
		&intent.Principal, &intent.PrincipalUID, &dispatch.Permit.ID, &dispatch.RequestID, &dispatch.Permit.ExpiresAt, &dispatch.ProofDigest,
		&dispatch.ConsumedAt, &intent.BindingPayloadDigest, &dispatch.Permit.CNPGAttemptID)
	if errors.Is(err, pgx.ErrNoRows) {
		return EffectDispatch{}, ErrNotFound
	}
	if err != nil || !intent.valid() || !jwsv1.ValidJTI(dispatch.Permit.ID) || !jwsv1.ValidJTI(dispatch.RequestID) ||
		!validTime(dispatch.ConsumedAt) || !validTime(dispatch.Permit.ExpiresAt) || !dispatch.ConsumedAt.Before(dispatch.Permit.ExpiresAt) ||
		!op.validCNPGAttemptID(dispatch.Permit.CNPGAttemptID) || !workloaddelivery.ValidMaterialDigest(dispatch.ProofDigest) {
		return EffectDispatch{}, ErrUnavailable
	}
	frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
	if err != nil || frozen.Digest != intent.ProviderPlanDigest || !frozen.Plan.matches(*intent) {
		return EffectDispatch{}, ErrUnavailable
	}
	if op.cnpgCreate() {
		attempt, err := readCNPGCreateAttempt(ctx, tx, accepted, frozen, op)
		if err != nil || attempt.CNPGAttemptID != dispatch.Permit.CNPGAttemptID || attempt.Intent != *intent ||
			!attempt.RetiredAt.IsZero() || dispatch.ConsumedAt.Before(attempt.ReservedAt) {
			return EffectDispatch{}, ErrUnavailable
		}
	}
	dispatch.Permit.RequestID = dispatch.RequestID
	dispatch.ConsumedAt, dispatch.Permit.ExpiresAt = dispatch.ConsumedAt.UTC(), dispatch.Permit.ExpiresAt.UTC()
	return dispatch, nil
}

func readEffectResolution(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, dispatch EffectDispatch) (*EffectResolution, error) {
	const query = `SELECT disposition, native_digest, proof_digest, resolved_at, COALESCE(published_material_digest, '')
		FROM iori_db_order.effect_resolutions WHERE ` + effectPredicate
	resolution := EffectResolution{Outcome: EffectOutcome{Intent: dispatch.Permit.Intent, PermitID: dispatch.Permit.ID, RequestID: dispatch.RequestID}}
	var disposition string
	err := tx.QueryRow(ctx, query, append(attemptArgs(accepted), string(dispatch.Permit.Intent.Operation))...).Scan(&disposition,
		&resolution.Outcome.NativeDigest, &resolution.ProofDigest, &resolution.ResolvedAt, &resolution.Outcome.PublishedMaterialDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	resolution.Outcome.Disposition = EffectDisposition(disposition)
	if err != nil || (resolution.Outcome.Disposition != EffectApplied && resolution.Outcome.Disposition != EffectRejected) ||
		!validTime(resolution.ResolvedAt) || resolution.ResolvedAt.Before(dispatch.ConsumedAt) ||
		!workloaddelivery.ValidMaterialDigest(resolution.ProofDigest) || !workloaddelivery.ValidMaterialDigest(resolution.Outcome.NativeDigest) ||
		!resolution.Outcome.validPublishedMaterial() {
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
	for _, op := range effectOperations {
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
