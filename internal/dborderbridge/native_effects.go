// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// NativeEffectConfig connects the real CNPG and OpenBao reconcilers to the
// external coordinator. Signing a publication is a provider-owned decision
// distinct from acknowledging an OpenBao response or persisting a resolution.
type NativeEffectConfig struct {
	Resources       *dbordereffect.CNPGReconciler
	Binding         *dbordereffect.OpenBaoBindingReconciler
	Registry        *dborderowner.EffectRegistry
	SignPublication func(context.Context, dborderowner.NativeEffectAttestation) ([]byte, error)
}

type nativeEffectAuthority struct {
	resources func(context.Context, dborderowner.AcceptedOrder) (*dborderowner.ResourceAttestation, []byte, error)
	binding   func(context.Context, dborderowner.EffectOrder, dbordereffect.OpenBaoBindingTarget) (dbordereffect.OpenBaoBindingObservation, error)
	read      func(context.Context, dborderowner.EffectOrder, bool) ([5]dborderowner.AppliedEffect, error)
	sign      func(context.Context, dborderowner.NativeEffectAttestation) ([]byte, error)
}

func NewNativeEffectAuthority(cfg NativeEffectConfig) (EffectAuthority, error) {
	if cfg.Resources == nil || cfg.Binding == nil || cfg.Registry == nil || cfg.SignPublication == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &nativeEffectAuthority{
		resources: cfg.Resources.Reconcile, binding: cfg.Binding.Reconcile,
		read: cfg.Registry.ReadAppliedEffects, sign: cfg.SignPublication,
	}, nil
}

func (a *nativeEffectAuthority) ReconcileResources(ctx context.Context, order dborderowner.AcceptedOrder) (*ResourceReport, error) {
	fact, proof, err := a.resources(ctx, order)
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
	observation, err := a.binding(ctx, order, target)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	outcome := observation.Outcome
	if outcome.Intent.Order != order || outcome.Intent.Operation != dborderowner.CreateBinding ||
		outcome.Disposition != dborderowner.EffectApplied || observation.Version != request.Binding.Reference.Version {
		return nil, dborderowner.ErrDenied
	}
	fact := dborderowner.PublicationAttestation{
		ResourceAttestation: dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: request.Resources},
		Binding:             target.Binding,
		Vault:               target.Vault,
	}
	effects, err := a.read(ctx, order, true)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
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
	return &PublicationReport{Attestation: fact, Proof: proof}, nil
}
