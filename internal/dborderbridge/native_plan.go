// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ResolveAdmittedCNPGOrder reads the exact accepted order for a literal
// target from an enrolled, read-only authority. The authority derives the
// order from native coordinates independently of the AdmissionReview body.
type ResolveAdmittedCNPGOrder func(context.Context, dbordereffect.CreateTarget) (dborderowner.EffectOrder, error)

type NativePlanConfig struct {
	CNPG                 dbordereffect.CNPGOrderPlanConfig
	OpenBao              dbordereffect.OpenBaoBindingPlanConfig
	Registry             dborderowner.Config
	ResolveAdmittedOrder ResolveAdmittedCNPGOrder
}

// NativePlan composes the same independently approved CNPG artifact and exact
// initial KV descriptor for the fence, reconciler, admission and material reader.
type NativePlan struct {
	renderer     *dbordereffect.CNPGOrderPlanRenderer
	binding      *dbordereffect.OpenBaoBindingPlan
	namespace    dbordereffect.NamespaceTarget
	writer       dbordereffect.WriterIdentity
	resolveOrder ResolveAdmittedCNPGOrder
}

func NewNativePlan(cfg NativePlanConfig) (*NativePlan, error) {
	profile := cfg.CNPG.Profile
	if profile.Namespace.Scope != cfg.Registry.Scope || profile.Namespace.ClusterID != cfg.Registry.ClusterID ||
		profile.Namespace.NamespaceUID != cfg.Registry.NamespaceUID || cfg.OpenBao.Scope != cfg.Registry.Scope ||
		cfg.OpenBao.Vault != cfg.Registry.Vault || cfg.OpenBao.VaultPathPrefix != cfg.Registry.VaultPathPrefix || cfg.ResolveAdmittedOrder == nil {
		return nil, dborderowner.ErrInvalid
	}
	renderer, err := dbordereffect.NewCNPGOrderPlanRenderer(cfg.CNPG)
	if err != nil {
		return nil, safeError(err)
	}
	// Retain only the coordinates needed for this read-only derivation.
	registry := dborderowner.Config{Scope: cfg.Registry.Scope, ClusterID: cfg.Registry.ClusterID, NamespaceUID: cfg.Registry.NamespaceUID,
		Vault: cfg.Registry.Vault, VaultPathPrefix: cfg.Registry.VaultPathPrefix}
	binding, err := dbordereffect.NewOpenBaoBindingPlan(cfg.OpenBao, registry.ExpectedBinding)
	if err != nil {
		return nil, safeError(err)
	}
	return &NativePlan{renderer: renderer, binding: binding, namespace: profile.Namespace, writer: profile.Writer,
		resolveOrder: cfg.ResolveAdmittedOrder}, nil
}

// CurrentPlan implements the fence's current provider plan port. Its only
// reads are local approved artifacts, so it can run under the fence lock.
func (p *NativePlan) CurrentPlan(ctx context.Context, order dborderowner.EffectOrder) (dborderowner.EffectPlan, error) {
	_, plan, _, err := p.load(ctx, order)
	return plan, err
}

func (p *NativePlan) ResolveObjects(ctx context.Context, order dborderowner.EffectOrder) ([]dbordereffect.CNPGCreateObject, error) {
	cnpg, _, _, err := p.load(ctx, order)
	return cnpg.Objects, err
}

func (p *NativePlan) ResolveCreatePlan(ctx context.Context, target dbordereffect.CreateTarget, writer dbordereffect.WriterIdentity) (dbordereffect.CreatePlan, error) {
	if target.NamespaceTarget != p.namespace || writer != p.writer {
		return dbordereffect.CreatePlan{}, dborderowner.ErrDenied
	}
	order, err := p.resolveOrder(ctx, target)
	if err != nil {
		return dbordereffect.CreatePlan{}, planReadError(err)
	}
	cnpg, _, digest, err := p.load(ctx, order)
	if err != nil {
		return dbordereffect.CreatePlan{}, err
	}
	for i, object := range cnpg.Objects {
		if object.Target == target {
			descriptor := cnpg.Descriptors[i]
			return dbordereffect.CreatePlan{Order: order, Operation: descriptor.Operation, Writer: writer,
				TargetDigest: descriptor.TargetDigest, PlanDigest: descriptor.PlanDigest, ProviderPlanDigest: digest}, nil
		}
	}
	return dbordereffect.CreatePlan{}, dborderowner.ErrDenied
}

// NativePlanJournal reads the existing WAL-confirmed order and frozen plan.
// Bind the journal after owner startup. CurrentPlan never waits on these reads.
type NativePlanJournal struct {
	ReadOrder      func(context.Context, dborderowner.Key) (dborderowner.Order, error)
	ReadFrozenPlan func(context.Context, dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error)
}

// MaterialReader resolves exact CNPG material coordinates from an admitted,
// pinned order and the already frozen complete plan. The provider's native
// reader independently reads the Kubernetes objects and credential material.
func (p *NativePlan) MaterialReader(journal NativePlanJournal) (func(context.Context, dborderowner.EffectOrder) (dbordereffect.CNPGMaterialOrder, error), error) {
	if journal.ReadOrder == nil || journal.ReadFrozenPlan == nil {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context, order dborderowner.EffectOrder) (dbordereffect.CNPGMaterialOrder, error) {
		return p.resolveMaterial(ctx, order, journal)
	}, nil
}

func (p *NativePlan) resolveMaterial(ctx context.Context, order dborderowner.EffectOrder, journal NativePlanJournal) (dbordereffect.CNPGMaterialOrder, error) {
	cnpg, _, digest, err := p.load(ctx, order)
	if err != nil {
		return dbordereffect.CNPGMaterialOrder{}, err
	}
	accepted, err := journal.ReadOrder(ctx, order.Key)
	if err != nil {
		return dbordereffect.CNPGMaterialOrder{}, planReadError(err)
	}
	if accepted.Accepted.Key != order.Key || accepted.Accepted.AttemptID != order.AttemptID || accepted.Accepted.DecisionID != order.DecisionID ||
		accepted.Accepted.Class != spec.DatabaseClassPostgresSmall || accepted.Accepted.AcceptedAt.IsZero() ||
		!workloaddelivery.ValidMaterialDigest(accepted.Accepted.EvidenceDigest) || !workloaddelivery.ValidMaterialDigest(accepted.ResourceEvidenceDigest) ||
		accepted.Resources == nil || !matchesNativePlanResources(p.namespace, *accepted.Resources) {
		return dbordereffect.CNPGMaterialOrder{}, dborderowner.ErrDenied
	}
	frozen, err := journal.ReadFrozenPlan(ctx, order)
	if err != nil {
		return dbordereffect.CNPGMaterialOrder{}, planReadError(err)
	}
	frozenDigest, err := dborderowner.CanonicalEffectPlanDigest(frozen.Plan)
	if err != nil || frozen.Plan.Order != order || frozen.FrozenAt.IsZero() || frozen.Digest != digest || frozenDigest != digest {
		return dbordereffect.CNPGMaterialOrder{}, dborderowner.ErrDenied
	}
	if ctx.Err() != nil {
		return dbordereffect.CNPGMaterialOrder{}, dborderowner.ErrUnavailable
	}
	return dbordereffect.CNPGMaterialOrder{Accepted: accepted.Accepted, ProviderPlanDigest: digest, Target: cnpg.MaterialTarget,
		Pin: dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: *accepted.Resources}}, nil
}

func (p *NativePlan) load(ctx context.Context, order dborderowner.EffectOrder) (dbordereffect.CNPGOrderPlan, dborderowner.EffectPlan, string, error) {
	binding, err := p.binding.Describe(order)
	if err != nil {
		return dbordereffect.CNPGOrderPlan{}, dborderowner.EffectPlan{}, "", planReadError(err)
	}
	cnpg, err := p.renderer.Load(ctx, order)
	if err != nil {
		return dbordereffect.CNPGOrderPlan{}, dborderowner.EffectPlan{}, "", planReadError(err)
	}
	operations := append(slices.Clone(cnpg.Descriptors[:]), binding)
	plan := dborderowner.EffectPlan{Order: order, Operations: operations}
	digest, err := dborderowner.CanonicalEffectPlanDigest(plan)
	if err != nil {
		return dbordereffect.CNPGOrderPlan{}, dborderowner.EffectPlan{}, "", dborderowner.ErrDenied
	}
	return cnpg, plan, digest, nil
}

func matchesNativePlanResources(namespace dbordereffect.NamespaceTarget, resources dborderowner.Resources) bool {
	if resources.ClusterID != namespace.ClusterID || resources.NamespaceUID != namespace.NamespaceUID {
		return false
	}
	seen := map[string]bool{namespace.NamespaceUID: true}
	for _, uid := range []string{resources.DatabaseClusterUID, resources.DatabaseUID, resources.RuntimeRoleUID} {
		if !jwsv1.ValidJTI(uid) || seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

func planReadError(err error) error {
	switch safeError(err) {
	case dborderowner.ErrDenied, dborderowner.ErrInvalid, dborderowner.ErrNotFound:
		return dborderowner.ErrDenied
	default:
		return dborderowner.ErrUnavailable
	}
}
