// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CNPGCreateAttempt is the durable pre-send reservation for one native CREATE.
// Its ID is assigned by the external writer before Kubernetes receives the
// request. Kubernetes independently assigns the later AdmissionReview UID.
// RetiredAt is set only when the reservation was closed before admission spent
// it. The attempt record itself is never updated.
type CNPGCreateAttempt struct {
	Intent        EffectIntent
	CNPGAttemptID string
	ReservedAt    time.Time
	RetiredAt     time.Time
}

type cnpgCreateAttemptRecord struct {
	CNPGCreateAttempt
	generation int64
}

func (op EffectOperation) cnpgCreate() bool {
	return op.valid() && op != CreateBinding
}

func (op EffectOperation) validCNPGAttemptID(id string) bool {
	if op.cnpgCreate() {
		return jwsv1.ValidJTI(id)
	}
	return id == ""
}

// ReserveCNPGCreate grants one new WAL-confirmed physical send. Any existing
// active attempt, including an exact replay or a lost confirmation, returns
// ErrConflict. A recovered reservation is evidence for observation and fencing,
// never an authorization to repeat the original send.
func (f *EffectFence) ReserveCNPGCreate(ctx context.Context, intent EffectIntent, attemptID string) error {
	if err := f.validateCNPGCreateAttempt(intent, attemptID); err != nil {
		return err
	}
	current, _, fingerprint, err := f.currentEffectPlan(ctx, intent.Order)
	if err != nil {
		return err
	}
	if fingerprint != intent.ProviderPlanDigest || !current.matches(intent) {
		return ErrDenied
	}
	_, err = transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (struct{}, error) {
		accepted, err := lockEffectOrder(ctx, tx, intent.Order)
		if err != nil {
			return struct{}{}, err
		}
		closed, err := effectClosedAt(ctx, tx, accepted)
		if err != nil {
			return struct{}{}, err
		}
		if !closed.IsZero() {
			return struct{}{}, ErrDenied
		}
		frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
		if err != nil {
			return struct{}{}, err
		}
		if frozen.Digest != fingerprint || !frozen.Plan.matches(intent) {
			return struct{}{}, ErrDenied
		}
		if err := cnpgCreateUndispatched(ctx, tx, accepted, intent.Operation); err != nil {
			return struct{}{}, err
		}
		previous, err := readCNPGCreateAttempt(ctx, tx, accepted, frozen, intent.Operation)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return struct{}{}, err
		}
		if err == nil && (previous.Intent != intent || previous.RetiredAt.IsZero()) {
			return struct{}{}, ErrConflict
		}
		const insert = `INSERT INTO iori_db_order.effect_cnpg_create_claims (` + scopeColumns + `, attempt_id, operation,
			generation, cnpg_attempt_id, provider_plan_digest, target_digest, plan_digest, principal, principal_uid)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9::text::uuid,$10,$11,$12,$13,$14::text::uuid) ON CONFLICT DO NOTHING`
		args := append(attemptArgs(accepted), string(intent.Operation), previous.generation+1, attemptID,
			fingerprint, intent.TargetDigest, intent.PlanDigest, intent.Principal, intent.PrincipalUID)
		row, err := tx.Exec(ctx, insert, args...)
		if err != nil {
			return struct{}{}, err
		}
		if row.RowsAffected() != 1 {
			return struct{}{}, ErrConflict
		}
		return struct{}{}, nil
	})
	if err != nil {
		return err
	}
	_, _, after, err := f.currentEffectPlan(ctx, intent.Order)
	if err != nil {
		return err
	}
	if after != fingerprint {
		return ErrDenied
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// RetireCNPGCreate permanently fences an exact unspent attempt before allowing
// another reservation. The same lock guards this tombstone and Consume. It is
// safe to repeat the exact retirement while it is still the latest attempt.
// This can drain an old plan after rotation or closure, without reauthorizing it.
func (f *EffectFence) RetireCNPGCreate(ctx context.Context, intent EffectIntent, attemptID string) error {
	if err := f.validateCNPGCreateAttempt(intent, attemptID); err != nil {
		return err
	}
	_, err := transact(ctx, f.store, pgx.ReadWrite, func(tx pgx.Tx) (struct{}, error) {
		accepted, err := lockEffectOrder(ctx, tx, intent.Order)
		if err != nil {
			return struct{}{}, err
		}
		if err := cnpgCreateUndispatched(ctx, tx, accepted, intent.Operation); err != nil {
			return struct{}{}, err
		}
		frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
		if err != nil {
			return struct{}{}, err
		}
		attempt, err := readCNPGCreateAttempt(ctx, tx, accepted, frozen, intent.Operation)
		if err != nil {
			return struct{}{}, err
		}
		if attempt.CNPGAttemptID != attemptID || attempt.Intent != intent {
			return struct{}{}, ErrConflict
		}
		if !attempt.RetiredAt.IsZero() {
			return struct{}{}, nil
		}
		const insert = `INSERT INTO iori_db_order.effect_cnpg_create_retirements (` + scopeColumns + `, attempt_id, operation, generation)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8) RETURNING retired_at`
		var retiredAt time.Time
		err = tx.QueryRow(ctx, insert, append(attemptArgs(accepted), string(intent.Operation), attempt.generation)...).Scan(&retiredAt)
		if err != nil || !validTime(retiredAt) || retiredAt.Before(attempt.ReservedAt) {
			return struct{}{}, ErrUnavailable
		}
		return struct{}{}, nil
	})
	return err
}

// FindCNPGCreateAttempt reads the latest durable attempt even after the order
// closes. It does not confer permission to send or retire anything.
func (f *EffectFence) FindCNPGCreateAttempt(ctx context.Context, order EffectOrder, operation EffectOperation) (CNPGCreateAttempt, error) {
	if err := f.authorize(order); err != nil {
		return CNPGCreateAttempt{}, err
	}
	if !operation.cnpgCreate() {
		return CNPGCreateAttempt{}, ErrInvalid
	}
	return transact(ctx, f.store, pgx.ReadOnly, func(tx pgx.Tx) (CNPGCreateAttempt, error) {
		accepted, err := findEffectOrder(ctx, tx, order)
		if err != nil {
			return CNPGCreateAttempt{}, err
		}
		frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
		if err != nil {
			return CNPGCreateAttempt{}, err
		}
		attempt, err := readCNPGCreateAttempt(ctx, tx, accepted, frozen, operation)
		return attempt.CNPGCreateAttempt, err
	})
}

func (f *EffectFence) validateCNPGCreateAttempt(intent EffectIntent, attemptID string) error {
	if err := f.authorize(intent.Order); err != nil {
		return err
	}
	if !intent.Operation.cnpgCreate() || !intent.valid() || !jwsv1.ValidJTI(attemptID) {
		return ErrInvalid
	}
	return nil
}

func cnpgCreateUndispatched(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, operation EffectOperation) error {
	_, err := readEffectDispatch(ctx, tx, accepted, operation)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil
	case err == nil:
		return ErrConflict
	default:
		return err
	}
}

func confirmReservedCNPGCreate(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, frozen FrozenEffectPlan, request EffectRequest) error {
	attempt, err := readCNPGCreateAttempt(ctx, tx, accepted, frozen, request.Intent.Operation)
	if errors.Is(err, ErrNotFound) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if attempt.CNPGAttemptID != request.CNPGAttemptID || attempt.Intent != request.Intent || !attempt.RetiredAt.IsZero() {
		return ErrDenied
	}
	return nil
}

func readCNPGCreateAttempt(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, frozen FrozenEffectPlan,
	operation EffectOperation,
) (cnpgCreateAttemptRecord, error) {
	const query = `SELECT c.cnpg_attempt_id::text, c.provider_plan_digest, c.target_digest, c.plan_digest, c.principal,
		c.principal_uid::text, c.reserved_at, r.retired_at, c.generation
		FROM iori_db_order.effect_cnpg_create_claims AS c
		LEFT JOIN iori_db_order.effect_cnpg_create_retirements AS r USING (` + scopeColumns + `, attempt_id, operation, generation)
		WHERE ` + effectPredicate + ` ORDER BY c.generation DESC LIMIT 1`
	var result cnpgCreateAttemptRecord
	result.Intent.Order = frozen.Plan.Order
	result.Intent.Operation = operation
	var retiredAt *time.Time
	err := tx.QueryRow(ctx, query, append(attemptArgs(accepted), string(operation))...).Scan(&result.CNPGAttemptID,
		&result.Intent.ProviderPlanDigest, &result.Intent.TargetDigest, &result.Intent.PlanDigest, &result.Intent.Principal,
		&result.Intent.PrincipalUID, &result.ReservedAt, &retiredAt, &result.generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return cnpgCreateAttemptRecord{}, ErrNotFound
	}
	if err != nil || !jwsv1.ValidJTI(result.CNPGAttemptID) || !validTime(result.ReservedAt) || result.generation <= 0 ||
		result.ReservedAt.Before(frozen.FrozenAt) || result.Intent.ProviderPlanDigest != frozen.Digest || !frozen.Plan.matches(result.Intent) {
		return cnpgCreateAttemptRecord{}, ErrUnavailable
	}
	if retiredAt != nil {
		if !validTime(*retiredAt) || retiredAt.Before(result.ReservedAt) {
			return cnpgCreateAttemptRecord{}, ErrUnavailable
		}
		result.RetiredAt = retiredAt.UTC()
	}
	result.ReservedAt = result.ReservedAt.UTC()
	return result, nil
}
