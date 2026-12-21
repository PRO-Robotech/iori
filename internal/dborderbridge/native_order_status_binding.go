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
	func(context.Context, dborderowner.ProviderOrderStatus) (nativeBindingObservation, error), error,
) {
	bao := config.OpenBao
	material := bao.Material
	if material.VerifyPostgres == nil {
		return nil, nil
	}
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

	return func(ctx context.Context, snapshot dborderowner.ProviderOrderStatus) (nativeBindingObservation, error) {
		var none nativeBindingObservation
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
		// Scope the witness to this one SQL probe. Neither its DSN nor its
		// TLS config escapes this call. Only a verified migration bootstrap
		// can attest a primary for an elevated, short-lived login.
		var result nativeBindingObservation
		materialConfig.VerifyPostgres = func(ctx context.Context, probe dbordereffect.CNPGMaterialProbe) (dbordereffect.CNPGMaterialSQLIdentity, error) {
			identity, err := dbordereffect.VerifyCNPGPostgres(ctx, probe)
			if err == nil && probe.VerifyApplicationACL && probe.MigrationBootstrap && identity.Primary &&
				identity.ServerLeafDERSHA256 == probe.ServerLeafDERSHA256 {
				result.migrationPrimary = identity.ServerLeafDERSHA256
				result.tlsValidUntil = identity.ServerTLSValidUntil
			}
			return identity, err
		}
		sourceMaterial, err := dbordereffect.NewCNPGMaterialAuthority(materialConfig)
		if err != nil {
			return none, err
		}

		bindingConfig := current
		bindingConfig.Material = sourceMaterial
		bindingConfig.ConfirmPublished = bao.ConfirmPublishedBinding
		if bao.ConfirmPublishedBinding != nil {
			bindingConfig.ExpectedPublishedMaterialDigest = snapshot.BindingPublishedMaterialDigest
		}
		if bao.ConfirmPublishedBinding != nil && config.CNPG.Plan.Profile.MigrationBootstrap {
			bindingConfig.ObservePublished = func(proof dbordereffect.CNPGPublishedBindingProof) {
				result.migrationPrimary = proof.SQL.ServerLeafDERSHA256
				result.tlsValidUntil = proof.SQL.ServerTLSValidUntil
			}
		}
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
		result.OpenBaoBindingRead, err = read(ctx, dbordereffect.OpenBaoBindingReadQuery{
			Source: current.Audit, Target: dbordereffect.OpenBaoBindingTarget{Vault: publication.Vault, Binding: publication.Binding},
			Order: order, FingerprintKeyID: current.FingerprintKeyID,
		})
		if err != nil {
			return none, err
		}
		return result, nil
	}, nil
}
