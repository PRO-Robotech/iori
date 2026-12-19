// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// OpenBaoBindingReconciler owns the initial write and recovery for an admitted
// order whose CNPG resources are already pinned. The outcome signer is
// independent of the broker and the fence verifies its proof before resolving.
type OpenBaoBindingReconciler struct {
	broker      *OpenBaoBroker
	material    *CNPGMaterialAuthority
	observer    *OpenBaoBindingObserver
	journal     bindingEffectJournal
	signOutcome func(context.Context, OpenBaoBindingObservation) ([]byte, error)
}

type bindingEffectJournal interface {
	Find(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.EffectRecord, error)
	FindFrozenPlan(context.Context, dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error)
	Resolve(context.Context, dborderowner.EffectOutcome, []byte) (dborderowner.EffectResolution, error)
}

func NewOpenBaoBindingReconciler(
	broker *OpenBaoBroker,
	material *CNPGMaterialAuthority,
	observer *OpenBaoBindingObserver,
	signOutcome func(context.Context, OpenBaoBindingObservation) ([]byte, error),
) (*OpenBaoBindingReconciler, error) {
	if broker == nil || material == nil || observer == nil || signOutcome == nil || broker.config.Fence == nil {
		return nil, dborderowner.ErrInvalid
	}
	write, read := broker.config, observer.cfg
	if write.Scope != material.cfg.Namespace.Scope || write.Scope != read.Scope ||
		write.Vault != read.Audit.Vault || write.VaultPathPrefix != read.VaultPathPrefix ||
		write.Identity != read.Identity || write.FingerprintKeyID != read.FingerprintKeyID ||
		write.AuditClock.Source != read.Audit || write.AuditClock.AuditClockUncertainty != read.AuditClockUncertainty {
		return nil, dborderowner.ErrDenied
	}
	return &OpenBaoBindingReconciler{broker: broker, material: material, observer: observer,
		journal: write.Fence, signOutcome: signOutcome}, nil
}

// Reconcile reads the WAL-confirmed dispatch before it can obtain credentials.
// A successful CAS acknowledgement still requires independent native evidence.
// Any uncertain result returns to the caller; the next pass recovers by reading
// the journal first. An applied observation can be published separately.
func (r *OpenBaoBindingReconciler) Reconcile(ctx context.Context, order dborderowner.EffectOrder,
	expected OpenBaoBindingTarget,
) (OpenBaoBindingObservation, error) {
	var empty OpenBaoBindingObservation
	if ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	target, _, err := r.broker.prepare(order)
	if err != nil {
		return empty, bindingPortError(err)
	}
	if target != expected {
		return empty, dborderowner.ErrDenied
	}
	record, err := r.journal.Find(ctx, order, dborderowner.CreateBinding)
	historical := err == nil
	switch {
	case errors.Is(err, dborderowner.ErrNotFound):
		if err := r.writeInitial(ctx, order); err != nil {
			return empty, bindingPortError(err)
		}
	case err != nil || ctx.Err() != nil:
		return empty, bindingPortError(err)
	}
	if record.Resolution != nil && record.Resolution.Outcome.Disposition != dborderowner.EffectApplied {
		return empty, dborderowner.ErrDenied
	}
	observation, err := r.observer.ObserveApplied(ctx, order)
	if err != nil || ctx.Err() != nil {
		return empty, ErrUnresolvedOpenBaoBinding
	}
	outcome := observation.Outcome
	if historical && (outcome.Intent != record.Dispatch.Permit.Intent ||
		outcome.PermitID != record.Dispatch.Permit.ID || outcome.RequestID != record.Dispatch.RequestID) {
		return empty, ErrUnresolvedOpenBaoBinding
	}
	if record.Resolution != nil {
		if record.Resolution.Outcome != outcome {
			return empty, ErrUnresolvedOpenBaoBinding
		}
		return observation, nil
	}
	if r.observer.cfg.EnvironmentScoped {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, observation.ValidUntil)
		defer cancel()
		if ctx.Err() != nil {
			return empty, ErrUnresolvedOpenBaoBinding
		}
	}
	proof, err := r.signOutcome(ctx, observation)
	if err != nil || len(proof) == 0 || len(proof) > maxProofSize || ctx.Err() != nil {
		return empty, bindingPortError(err)
	}
	resolution, err := r.journal.Resolve(ctx, outcome, proof)
	if err != nil || resolution.Outcome != outcome || ctx.Err() != nil {
		return empty, bindingPortError(err)
	}
	return observation, nil
}

func (r *OpenBaoBindingReconciler) writeInitial(ctx context.Context, order dborderowner.EffectOrder) error {
	if ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	frozen, err := r.journal.FindFrozenPlan(ctx, order)
	if err != nil {
		return err
	}
	descriptor, err := r.broker.Describe(order)
	if err != nil {
		return err
	}
	if frozen.Plan.Order != order || !slices.Contains(frozen.Plan.Operations, descriptor) {
		return dborderowner.ErrDenied
	}
	values, proof, err := r.material.read(ctx, order, frozen.Digest)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, proof.ValidUntil)
	defer cancel()
	_, err = r.broker.Write(ctx, order, values)
	return err
}
