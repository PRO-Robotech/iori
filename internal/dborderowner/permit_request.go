// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// ConfirmPermitRequest reads the same current and frozen plans and the order's
// dispatch prerequisites before a signer issues or verifies an effect permit.
// Consume and ClaimBindingIssuePermit still enforce those facts under lock.
func (f *EffectFence) ConfirmPermitRequest(ctx context.Context, request EffectRequest) error {
	intent := request.Intent
	if ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if err := f.authorize(intent.Order); err != nil {
		return err
	}
	if !intent.valid() || !jwsv1.ValidJTI(request.RequestID) || !intent.Operation.validCNPGAttemptID(request.CNPGAttemptID) {
		return ErrInvalid
	}
	current, _, digest, err := f.currentEffectPlan(ctx, intent.Order)
	if err != nil {
		return err
	}
	if digest != intent.ProviderPlanDigest || !current.matches(intent) {
		return ErrDenied
	}
	_, err = transact(ctx, f.store, pgx.ReadOnly, func(tx pgx.Tx) (struct{}, error) {
		accepted, err := findEffectOrder(ctx, tx, intent.Order)
		if err != nil {
			return struct{}{}, err
		}
		frozen, err := openEffectPlan(ctx, tx, accepted, intent, digest)
		if err != nil {
			return struct{}{}, err
		}
		if intent.Operation == CreateBinding {
			if err := f.bindingPrerequisites(ctx, tx, accepted); err != nil {
				return struct{}{}, err
			}
			return struct{}{}, bindingUndispatched(ctx, tx, accepted)
		}
		if err := cnpgCreateUndispatched(ctx, tx, accepted, intent.Operation); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, confirmReservedCNPGCreate(ctx, tx, accepted, frozen, request)
	})
	return err
}

func openEffectPlan(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, intent EffectIntent, digest string) (FrozenEffectPlan, error) {
	closed, err := effectClosedAt(ctx, tx, accepted)
	if err != nil {
		return FrozenEffectPlan{}, err
	}
	if !closed.IsZero() {
		return FrozenEffectPlan{}, ErrDenied
	}
	frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
	if err != nil {
		return FrozenEffectPlan{}, err
	}
	if frozen.Digest != digest || !frozen.Plan.matches(intent) {
		return FrozenEffectPlan{}, ErrDenied
	}
	return frozen, nil
}
