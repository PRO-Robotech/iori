// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// nativeOrderStatusBindingReader wires only the existing read-side OpenBao
// and CNPG ports. No reconciliation, write permits or effect resolution can
// be reached through the returned function.
func (o *NativeOwner) nativeOrderStatusBindingReader(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig) (
	func(context.Context, dborderowner.ProviderOrderStatus) (dbordereffect.OpenBaoBindingRead, error), error,
) {
	bao := config.OpenBao
	material := bao.Material
	if material.VerifyPostgres == nil {
		return nil, nil
	}
	// The status claim specifically requires a fresh connection and SQL from
	// the native provider. VerifyCNPGPostgres pins the driver auth, TLS and
	// exact database and role using protected material, inside the owner.
	material.VerifyPostgres = dbordereffect.VerifyCNPGPostgres

	plan, err := NewNativePlan(NativePlanConfig{CNPG: config.CNPG.Plan, OpenBao: bao.Broker.BindingPlanConfig(), Registry: config.Registry})
	if err != nil {
		return nil, err
	}
	enrollment := bao.Enrollment
	enrollment.EnvironmentScoped = true
	source, err := dbordereffect.NewOpenBaoProviderProbe(bao.Broker, bao.NativeIssuer, enrollment, probe.OpenBao)
	if err != nil {
		return nil, err
	}
	current := bao.Current
	if current.Scope != config.Registry.Scope || current.Audit != bao.NativeIssuer.Audit ||
		current.VaultPathPrefix != bao.Broker.VaultPathPrefix || current.Broker != bao.Broker.Identity ||
		current.FingerprintKeyID != bao.Broker.FingerprintKeyID || current.FingerprintKey != bao.Broker.FingerprintKey {
		return nil, dborderowner.ErrDenied
	}
	current.EnvironmentScoped = true
	current.AttestSource = source.AttestSource
	current.ExpectedBinding = o.registry.ExpectedBinding

	return func(ctx context.Context, snapshot dborderowner.ProviderOrderStatus) (dbordereffect.OpenBaoBindingRead, error) {
		var none dbordereffect.OpenBaoBindingRead
		accepted, publication := snapshot.Order.Accepted, snapshot.Order.Publication
		order := dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
		frozen := snapshot.FrozenPlan
		if order.Key.Scope != current.Scope || publication == nil || frozen.Digest == "" || frozen.Plan.Order != order {
			return none, dborderowner.ErrDenied
		}
		// The already confirmed snapshot identifies both the accepted order
		// and its frozen plan. The caller rechecks both after the live SQL read.
		facts, err := plan.MaterialReader(NativePlanJournal{
			ReadOrder: func(ctx context.Context, key dborderowner.Key) (dborderowner.Order, error) {
				if key != order.Key {
					return dborderowner.Order{}, dborderowner.ErrDenied
				}
				return snapshot.Order, ctx.Err()
			},
			ReadFrozenPlan: func(ctx context.Context, key dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
				if key != order {
					return dborderowner.FrozenEffectPlan{}, dborderowner.ErrDenied
				}
				return frozen, ctx.Err()
			},
		})
		if err != nil {
			return none, err
		}
		materialConfig := material
		materialConfig.ReadOrder = facts
		sourceMaterial, err := dbordereffect.NewCNPGMaterialAuthority(materialConfig)
		if err != nil {
			return none, err
		}

		bindingConfig := current
		bindingConfig.Material = sourceMaterial
		bindingConfig.ResolvePlan = func(ctx context.Context, key dborderowner.EffectOrder) (dborderowner.EffectPlan, error) {
			if key != order {
				return dborderowner.EffectPlan{}, dborderowner.ErrDenied
			}
			return frozen.Plan, ctx.Err()
		}
		read, err := dbordereffect.NewOpenBaoCurrentBindingReader(bindingConfig)
		if err != nil {
			return none, err
		}
		return read(ctx, dbordereffect.OpenBaoBindingReadQuery{
			Source: current.Audit, Target: dbordereffect.OpenBaoBindingTarget{Vault: publication.Vault, Binding: publication.Binding},
			Order: order, FingerprintKeyID: current.FingerprintKeyID,
		})
	}, nil
}
