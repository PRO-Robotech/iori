// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// NativeEffectConfig connects the real CNPG and OpenBao reconcilers to the
// external coordinator. Signing a publication is a provider-owned decision
// distinct from acknowledging an OpenBao response or persisting a resolution.
type NativeEffectConfig struct {
	Resources         *dbordereffect.CNPGReconciler
	Binding           *dbordereffect.OpenBaoBindingReconciler
	Registry          *dborderowner.EffectRegistry
	EnvironmentScoped bool
	SignPublication   func(context.Context, dborderowner.NativeEffectAttestation) ([]byte, error)
}

type nativeEffectAuthority struct {
	nativeResourceReconciler
	binding           func(context.Context, dborderowner.EffectOrder, dbordereffect.OpenBaoBindingTarget) (dbordereffect.OpenBaoBindingObservation, error)
	read              func(context.Context, dborderowner.EffectOrder) ([5]dborderowner.AppliedEffect, databaseidentity.OpenBaoEnrollment, error)
	sign              func(context.Context, dborderowner.NativeEffectAttestation) ([]byte, error)
	environmentScoped bool
}

func NewNativeEffectAuthority(cfg NativeEffectConfig) (EffectAuthority, error) {
	if cfg.Resources == nil || cfg.Binding == nil || cfg.Registry == nil || cfg.SignPublication == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &nativeEffectAuthority{
		nativeResourceReconciler: cfg.Resources.Reconcile, binding: cfg.Binding.Reconcile,
		read: cfg.Registry.ReadAppliedPublication, sign: cfg.SignPublication, environmentScoped: cfg.EnvironmentScoped,
	}, nil
}

type nativeResourceReconciler func(context.Context, dborderowner.AcceptedOrder) (*dborderowner.ResourceAttestation, []byte, error)

func (r nativeResourceReconciler) ReconcileResources(ctx context.Context, order dborderowner.AcceptedOrder) (*ResourceReport, error) {
	fact, proof, err := r(ctx, order)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	if fact == nil && len(proof) == 0 {
		return nil, nil
	}
	if fact == nil || len(proof) == 0 || fact.Key != order.Key || fact.AttemptID != order.AttemptID {
		return nil, dborderowner.ErrDenied
	}
	return &ResourceReport{Attestation: *fact, Proof: proof}, nil
}

func (a *nativeEffectAuthority) ReconcileBinding(ctx context.Context, request BindingRequest) (*PublicationReport, error) {
	accepted := request.Accepted
	order := dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	target := dbordereffect.OpenBaoBindingTarget{Vault: request.Vault, Binding: request.Binding}
	if target.Binding.Reference.Version != "1" || !publicationVaultMatches(order.Key.Scope, target.Vault, a.environmentScoped) {
		return nil, dborderowner.ErrDenied
	}
	observation, err := a.binding(ctx, order, target)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	outcome := observation.Outcome
	if outcome.Intent.Order != order || outcome.Intent.Operation != dborderowner.CreateBinding ||
		outcome.Disposition != dborderowner.EffectApplied || observation.Version != "1" {
		return nil, dborderowner.ErrDenied
	}
	if !validPublicationEnrollment(order.Key.Scope, target.Vault, a.environmentScoped, observation.Enrollment) {
		return nil, dborderowner.ErrUnavailable
	}
	var validUntil time.Time
	if a.environmentScoped {
		validUntil = observation.ValidUntil
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, validUntil)
		defer cancel()
		if ctx.Err() != nil {
			return nil, dborderowner.ErrUnavailable
		}
	}
	fact := dborderowner.PublicationAttestation{
		ResourceAttestation: dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: request.Resources},
		Binding:             target.Binding,
		Vault:               target.Vault,
		Enrollment:          observation.Enrollment,
	}
	effects, issued, err := a.read(ctx, order)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	if issued != fact.Enrollment {
		return nil, dborderowner.ErrUnavailable
	}
	if effects[4].Resolution.Outcome != outcome {
		return nil, dborderowner.ErrDenied
	}
	proof, err := a.sign(ctx, dborderowner.NativeEffectAttestation{Resources: fact.ResourceAttestation, Publication: fact, Effects: effects})
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	if len(proof) == 0 {
		return nil, dborderowner.ErrDenied
	}
	return &PublicationReport{Attestation: fact, Proof: proof, ValidUntil: validUntil}, nil
}
