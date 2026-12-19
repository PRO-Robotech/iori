// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const maxBindingIssuanceLifetime = 30 * time.Second

// BindingIssuance is proof of one credential issuance for an exact request.
// SourceDigest identifies the enrolled audit source. The two HMACs are from
// that source's audit device. PermitProofDigest identifies the signed permit
// checked before minting the credential. Enrollment identifies the native
// scope and mount confirmed while issuing the exact request.
type BindingIssuance struct {
	Intent            EffectIntent
	RequestID         string
	PermitID          string
	PermitProofDigest string
	SourceDigest      string
	AccessorHash      string
	CorrelationHash   string
	IssuedAt          time.Time
	ExpiresAt         time.Time
	Enrollment        databaseidentity.OpenBaoEnrollment `json:",omitzero"`
}

func (i BindingIssuance) valid() bool {
	return i.Intent.Operation == CreateBinding && i.Intent.valid() &&
		jwsv1.ValidJTI(i.RequestID) && jwsv1.ValidJTI(i.PermitID) &&
		workloaddelivery.ValidMaterialDigest(i.PermitProofDigest) &&
		workloaddelivery.ValidMaterialDigest(i.SourceDigest) &&
		validBindingAuditHash(i.AccessorHash) && validBindingAuditHash(i.CorrelationHash) &&
		validTime(i.IssuedAt) && validTime(i.ExpiresAt) && i.ExpiresAt.After(i.IssuedAt) &&
		!i.ExpiresAt.After(i.IssuedAt.Add(maxBindingIssuanceLifetime)) &&
		i.IssuedAt.Equal(i.IssuedAt.Truncate(time.Microsecond)) && i.ExpiresAt.Equal(i.ExpiresAt.Truncate(time.Microsecond))
}

func validBindingAuditHash(s string) bool {
	digest, ok := strings.CutPrefix(s, "hmac-")
	return ok && workloaddelivery.ValidMaterialDigest(digest)
}

type bindingIssuanceRecord struct {
	BindingIssuance
	ProofDigest string
	RecordedAt  time.Time
}

func (i bindingIssuanceRecord) matches(permit EffectPermit, proofDigest string) bool {
	return i.Intent == permit.Intent && i.RequestID == permit.RequestID &&
		i.PermitID == permit.ID && i.PermitProofDigest == proofDigest
}

func (i bindingIssuanceRecord) usableAt(at time.Time) bool {
	return !at.Before(i.RecordedAt) && at.Before(i.ExpiresAt)
}

// ClaimBindingIssuePermit reserves the exact signed permit and request before
// the native credential call. Only the first WAL-confirmed claim may mint.
// An ambiguous claim or mint cannot be retried with either of the same IDs.
func (f *EffectFence) ClaimBindingIssuePermit(ctx context.Context, permit EffectPermit, request EffectRequest, proof []byte) error {
	if permit.Intent.Operation != CreateBinding {
		return ErrInvalid
	}
	if f.verifiers.VerifyBindingIssuance == nil {
		return ErrDenied
	}
	if err := f.validateEffectPermit(permit, request); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, permit.ExpiresAt)
	defer cancel()
	fingerprint, proofDigest, err := f.verifyEffectPermit(ctx, permit, proof)
	if err != nil {
		return err
	}
	order := permit.Intent.Order
	_, err = transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (struct{}, error) {
		accepted, _, err := f.lockOpenBinding(ctx, tx, permit.Intent, fingerprint)
		if err != nil {
			return struct{}{}, err
		}
		const insert = `INSERT INTO iori_db_order.effect_binding_claims (` + scopeColumns + `, attempt_id,
			provider_plan_digest, binding_payload_digest, request_id, permit_id, permit_proof_digest, permit_expires_at)
			SELECT $1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9::text::uuid,$10::text::uuid,$11,$12::timestamptz
			WHERE pg_catalog.clock_timestamp() < $12::timestamptz
			ON CONFLICT DO NOTHING`
		args := append(attemptArgs(accepted), fingerprint, permit.Intent.BindingPayloadDigest, request.RequestID,
			permit.ID, proofDigest, permit.ExpiresAt)
		inserted, err := tx.Exec(ctx, insert, args...)
		if err != nil {
			return struct{}{}, err
		}
		if inserted.RowsAffected() != 1 {
			return struct{}{}, ErrConflict
		}
		return struct{}{}, nil
	})
	if err != nil {
		return err
	}
	return f.confirmBindingPlan(ctx, order, fingerprint, permit.ExpiresAt)
}

// RecordBindingIssuance stores the credential authority's authenticated
// redacted result before any binding dispatch. Only an exact live replay of
// the same record and attestation is idempotent. Other request UIDs can retry
// until a binding dispatch wins the order's operation lock.
func (f *EffectFence) RecordBindingIssuance(ctx context.Context, issuance BindingIssuance, proof []byte) (BindingIssuance, error) {
	order := issuance.Intent.Order
	if err := f.authorize(order); err != nil {
		return BindingIssuance{}, err
	}
	if !issuance.valid() || !validOpenBaoEnrollment(order.Key.Scope, f.store.config.Vault, f.store.config.EnvironmentScoped, issuance.Enrollment) {
		return BindingIssuance{}, ErrInvalid
	}
	issuance.IssuedAt, issuance.ExpiresAt = issuance.IssuedAt.UTC(), issuance.ExpiresAt.UTC()
	now := time.Now()
	if now.Before(issuance.IssuedAt) || !now.Before(issuance.ExpiresAt) || f.verifiers.VerifyBindingIssuance == nil {
		return BindingIssuance{}, ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, issuance.ExpiresAt)
	defer cancel()
	current, _, fingerprint, err := f.currentEffectPlan(ctx, order)
	if err != nil {
		return BindingIssuance{}, err
	}
	if fingerprint != issuance.Intent.ProviderPlanDigest || !current.matches(issuance.Intent) {
		return BindingIssuance{}, ErrDenied
	}
	evidence, err := verifyEvidence(ctx, proof, func(proof []byte) (bool, error) {
		return f.verifiers.VerifyBindingIssuance(ctx, issuance, proof)
	})
	if err != nil {
		return BindingIssuance{}, err
	}
	result, err := transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (BindingIssuance, error) {
		accepted, frozen, err := f.lockOpenBinding(ctx, tx, issuance.Intent, fingerprint)
		if err != nil {
			return BindingIssuance{}, err
		}
		if issuance.IssuedAt.Before(frozen.FrozenAt) || !time.Now().Before(issuance.ExpiresAt) {
			return BindingIssuance{}, ErrDenied
		}
		if err := requireBindingIssueClaim(ctx, tx, accepted, issuance); err != nil {
			return BindingIssuance{}, err
		}
		const insert = `INSERT INTO iori_db_order.effect_binding_issuances (` + scopeColumns + `, attempt_id,
			provider_plan_digest, target_digest, plan_digest, principal, principal_uid, binding_payload_digest,
			request_id, permit_id, permit_proof_digest, source_digest, accessor_hash, correlation_hash,
			issued_at, expires_at, proof_digest, openbao_generation, openbao_namespace_id, openbao_mount_accessor)
			SELECT $1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9,$10,$11::text::uuid,$12,$13::text::uuid,
				$14::text::uuid,$15,$16,$17,$18,$19::timestamptz,$20::timestamptz,$21,$22,$23,$24
			WHERE $19::timestamptz <= pg_catalog.clock_timestamp() AND pg_catalog.clock_timestamp() < $20::timestamptz
			ON CONFLICT DO NOTHING`
		intent := issuance.Intent
		args := append(attemptArgs(accepted), fingerprint, intent.TargetDigest, intent.PlanDigest, intent.Principal, intent.PrincipalUID,
			intent.BindingPayloadDigest, issuance.RequestID, issuance.PermitID, issuance.PermitProofDigest, issuance.SourceDigest,
			issuance.AccessorHash, issuance.CorrelationHash, issuance.IssuedAt, issuance.ExpiresAt, evidence,
			issuance.Enrollment.Generation, issuance.Enrollment.NamespaceID, issuance.Enrollment.MountAccessor)
		if _, err := tx.Exec(ctx, insert, args...); err != nil {
			return BindingIssuance{}, err
		}
		record, err := f.store.readBindingIssuance(ctx, tx, accepted, frozen, issuance.RequestID)
		if errors.Is(err, ErrNotFound) {
			return BindingIssuance{}, ErrConflict
		}
		if err != nil {
			return BindingIssuance{}, err
		}
		if record.BindingIssuance != issuance || record.ProofDigest != evidence {
			return BindingIssuance{}, ErrConflict
		}
		return record.BindingIssuance, nil
	})
	if err != nil {
		return BindingIssuance{}, err
	}
	if err := f.confirmBindingPlan(ctx, order, fingerprint, issuance.ExpiresAt); err != nil {
		return BindingIssuance{}, err
	}
	return result, nil
}

// FindBindingIssuance recovers the original, WAL-confirmed record for this
// order and request, including after permit expiry, closure or plan rotation.
// If the request dispatched, the record must still match that exact history.
func (f *EffectFence) FindBindingIssuance(ctx context.Context, order EffectOrder, requestID string) (BindingIssuance, error) {
	if err := f.authorize(order); err != nil {
		return BindingIssuance{}, err
	}
	if !jwsv1.ValidJTI(requestID) {
		return BindingIssuance{}, ErrInvalid
	}
	return transact(ctx, f.store, pgx.ReadOnly, func(tx pgx.Tx) (BindingIssuance, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return BindingIssuance{}, err
		}
		frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
		if err != nil {
			return BindingIssuance{}, err
		}
		record, err := f.store.readBindingIssuance(ctx, tx, accepted, frozen, requestID)
		if err != nil {
			return BindingIssuance{}, err
		}
		dispatch, err := readEffectDispatch(ctx, tx, accepted, CreateBinding)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return BindingIssuance{}, err
		}
		if dispatch.RequestID == requestID && (!record.matches(dispatch.Permit, dispatch.ProofDigest) || !record.usableAt(dispatch.ConsumedAt)) {
			return BindingIssuance{}, ErrUnavailable
		}
		return record.BindingIssuance, nil
	})
}

func (s *Store) readBindingIssuance(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, frozen FrozenEffectPlan, requestID string) (bindingIssuanceRecord, error) {
	const query = `SELECT provider_plan_digest, target_digest, plan_digest, principal, principal_uid::text,
		binding_payload_digest, request_id::text, permit_id::text, permit_proof_digest, source_digest, accessor_hash, correlation_hash,
		issued_at, expires_at, proof_digest, recorded_at, openbao_generation, openbao_namespace_id, openbao_mount_accessor
		FROM iori_db_order.effect_binding_issuances WHERE ` + attemptPredicate + ` AND request_id = $7::text::uuid`
	var record bindingIssuanceRecord
	intent := &record.Intent
	intent.Order = frozen.Plan.Order
	intent.Operation = CreateBinding
	err := tx.QueryRow(ctx, query, append(attemptArgs(accepted), requestID)...).Scan(&intent.ProviderPlanDigest, &intent.TargetDigest,
		&intent.PlanDigest, &intent.Principal, &intent.PrincipalUID, &intent.BindingPayloadDigest, &record.RequestID, &record.PermitID,
		&record.PermitProofDigest, &record.SourceDigest, &record.AccessorHash, &record.CorrelationHash, &record.IssuedAt, &record.ExpiresAt,
		&record.ProofDigest, &record.RecordedAt, &record.Enrollment.Generation, &record.Enrollment.NamespaceID, &record.Enrollment.MountAccessor)
	if errors.Is(err, pgx.ErrNoRows) {
		return bindingIssuanceRecord{}, ErrNotFound
	}
	if err != nil || !record.valid() || record.RequestID != requestID || record.Intent.ProviderPlanDigest != frozen.Digest ||
		!validOpenBaoEnrollment(accepted.Key.Scope, s.config.Vault, s.config.EnvironmentScoped, record.Enrollment) ||
		!frozen.Plan.matches(record.Intent) || !workloaddelivery.ValidMaterialDigest(record.ProofDigest) ||
		!validTime(record.RecordedAt) || record.IssuedAt.Before(frozen.FrozenAt) ||
		record.RecordedAt.Before(record.IssuedAt) || !record.RecordedAt.Before(record.ExpiresAt) {
		return bindingIssuanceRecord{}, ErrUnavailable
	}
	if err := requireBindingIssueClaim(ctx, tx, accepted, record.BindingIssuance); err != nil {
		return bindingIssuanceRecord{}, ErrUnavailable
	}
	record.IssuedAt, record.ExpiresAt, record.RecordedAt = record.IssuedAt.UTC(), record.ExpiresAt.UTC(), record.RecordedAt.UTC()
	return record, nil
}

func requireBindingIssueClaim(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, issuance BindingIssuance) error {
	const query = `SELECT EXISTS (SELECT FROM iori_db_order.effect_binding_claims WHERE ` + attemptPredicate + `
		AND request_id = $7::text::uuid AND permit_id = $8::text::uuid AND permit_proof_digest = $9
		AND provider_plan_digest = $10 AND binding_payload_digest = $11
		AND claimed_at <= $12::timestamptz AND $13::timestamptz <= permit_expires_at)`
	args := append(attemptArgs(accepted), issuance.RequestID, issuance.PermitID, issuance.PermitProofDigest,
		issuance.Intent.ProviderPlanDigest, issuance.Intent.BindingPayloadDigest, issuance.IssuedAt, issuance.ExpiresAt)
	var matched bool
	if err := tx.QueryRow(ctx, query, args...).Scan(&matched); err != nil {
		return err
	}
	if !matched {
		return ErrDenied
	}
	return nil
}

func (f *EffectFence) lockOpenBinding(ctx context.Context, tx pgx.Tx, intent EffectIntent, fingerprint string) (AcceptedOrder, FrozenEffectPlan, error) {
	accepted, err := lockEffectOrder(ctx, tx, intent.Order)
	if err != nil {
		return AcceptedOrder{}, FrozenEffectPlan{}, err
	}
	closed, err := effectClosedAt(ctx, tx, accepted)
	if err != nil {
		return AcceptedOrder{}, FrozenEffectPlan{}, err
	}
	if !closed.IsZero() {
		return AcceptedOrder{}, FrozenEffectPlan{}, ErrDenied
	}
	frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
	if err != nil {
		return AcceptedOrder{}, FrozenEffectPlan{}, err
	}
	if frozen.Digest != fingerprint || !frozen.Plan.matches(intent) {
		return AcceptedOrder{}, FrozenEffectPlan{}, ErrDenied
	}
	if err := f.bindingPrerequisites(ctx, tx, accepted); err != nil {
		return AcceptedOrder{}, FrozenEffectPlan{}, err
	}
	if err := bindingUndispatched(ctx, tx, accepted); err != nil {
		return AcceptedOrder{}, FrozenEffectPlan{}, err
	}
	return accepted, frozen, nil
}

func bindingUndispatched(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) error {
	_, err := readEffectDispatch(ctx, tx, accepted, CreateBinding)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrConflict
}

func (f *EffectFence) bindingPrerequisites(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) error {
	if _, err := appliedOrderEffects(ctx, tx, accepted, false); err != nil {
		return err
	}
	resources, err := f.store.readResources(ctx, tx, accepted)
	if err != nil {
		return err
	}
	if resources == nil {
		return ErrNotFound
	}
	return nil
}

func (f *EffectFence) confirmBindingPlan(ctx context.Context, order EffectOrder, fingerprint string, expires time.Time) error {
	_, _, current, err := f.currentEffectPlan(ctx, order)
	if err != nil {
		return err
	}
	if current != fingerprint {
		return ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(expires) {
		return ErrUnavailable
	}
	return nil
}
