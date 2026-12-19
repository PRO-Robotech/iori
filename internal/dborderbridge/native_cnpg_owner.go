// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativeCNPGOwnerConfig installs the scoped authorities for accepted orders.
// OpenBaoPlan supplies the public binding descriptor for the complete fence
// plan. OpenBao transport and credential issuance have a separate lifetime.
type NativeCNPGOwnerConfig struct {
	Database                *pgxpool.Config
	Registry                dborderowner.Config
	WAL                     store.WALAuthority
	Proof                   NativeProofAuthorities
	MaxPermit               time.Duration
	ControllerID            string
	ControllerHomeAccountID string
	InstallationWorkload    InstallationWorkloadTarget
	Targets                 TargetReader
	CNPG                    NativeCNPGAuthorities
	OpenBaoPlan             dbordereffect.OpenBaoBindingPlanConfig
}

// NativeCNPGOwner exposes the guarded Kubernetes admission webhook and the
// accepted-order resource phase. The caller owns the webhook's TLS listener.
type NativeCNPGOwner struct {
	Admission http.Handler
	registry  *dborderowner.Store
	target    orderTarget
	stage     resourceStage
}

func (o *NativeCNPGOwner) Close() { o.registry.Close() }

// OpenNativeCNPGOwner opens the resource phase for an already accepted order.
// OpenNativeOwnerWithProviderProbe separately establishes provider readiness.
func OpenNativeCNPGOwner(ctx context.Context, config NativeCNPGOwnerConfig) (*NativeCNPGOwner, error) {
	if !config.matchesRegistry() {
		return nil, dborderowner.ErrDenied
	}
	plan, err := config.buildPlan()
	if err != nil {
		return nil, err
	}
	proof, err := config.proofVerifier(false)
	if err != nil {
		return nil, err
	}
	ports, err := config.open(ctx, plan, proof, nil)
	if err != nil {
		return nil, err
	}
	resources := nativeResourceReconciler(ports.reconciler.Reconcile)
	stage := resourceStage{registry: ports.effectsRegistry, reconcile: resources.ReconcileResources, clusterID: config.Registry.ClusterID,
		namespaceUID: config.Registry.NamespaceUID, vault: config.Registry.Vault, environmentScoped: config.Registry.EnvironmentScoped}
	return &NativeCNPGOwner{Admission: ports.admission, registry: ports.registry, target: ports.target, stage: stage}, nil
}

// ReconcileResources rechecks the current controller target and the exact
// WAL-confirmed admission before advancing the native resource phase. A nil
// result with no error leaves the order pending. A resource result is the
// durable pin that a full native owner can use for publication.
func (o *NativeCNPGOwner) ReconcileResources(ctx context.Context, accepted dborderowner.AcceptedOrder) (*dborderowner.Resources, error) {
	if accepted.Key.Scope != o.target.scope {
		return nil, dborderowner.ErrDenied
	}
	source, err := o.target.readOrderSource(ctx, accepted.Key.RequestID)
	if err != nil {
		return nil, err
	}
	order, err := o.stage.registry.Find(ctx, source.Key)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	confirmed := order.Accepted
	if !matchesAccepted(source, confirmed) || confirmed.Admission != accepted.Admission ||
		confirmed.EvidenceDigest != accepted.EvidenceDigest || !confirmed.AcceptedAt.Equal(accepted.AcceptedAt) {
		return nil, dborderowner.ErrConflict
	}
	prepared, err := o.stage.advance(ctx, order)
	return prepared.resources, err
}

func (config NativeCNPGOwnerConfig) matchesRegistry() bool {
	owner, cnpg := config.Registry, config.CNPG
	ns := cnpg.Writer.Namespace
	return ns.Scope == owner.Scope && ns.ClusterID == owner.ClusterID && ns.NamespaceUID == owner.NamespaceUID &&
		cnpg.Admission.Namespace == ns && cnpg.Observer.Namespace == ns &&
		cnpg.Writer.Writer == cnpg.Admission.Writer && cnpg.Writer.Writer == cnpg.Observer.Writer
}

func (config NativeCNPGOwnerConfig) buildPlan() (*NativePlan, error) {
	cnpg := config.CNPG
	if !cnpg.Guard.CoversWriter(cnpg.Writer, cnpg.Observer.WebhookName) ||
		cnpg.Plan.Profile.Namespace != cnpg.Writer.Namespace || cnpg.Plan.Profile.Writer != cnpg.Writer.Writer {
		return nil, dborderowner.ErrDenied
	}
	return NewNativePlan(NativePlanConfig{CNPG: cnpg.Plan, OpenBao: config.OpenBaoPlan, Registry: config.Registry})
}

func (config NativeCNPGOwnerConfig) proofVerifier(publication bool) (*dborderproof.Verifier, error) {
	if config.MaxPermit <= 0 {
		return nil, dborderowner.ErrInvalid
	}
	for _, role := range [...]dborderproof.Role{
		dborderproof.AdmissionRole, dborderproof.PermitRole, dborderproof.OutcomeRole,
		dborderproof.CloseRole, dborderproof.ResourcesRole,
	} {
		if _, ok := config.Proof.Keys[role]; !ok {
			return nil, dborderowner.ErrInvalid
		}
	}
	if _, ok := config.Proof.Keys[dborderproof.PublicationRole]; publication && !ok {
		return nil, dborderowner.ErrInvalid
	}
	return dborderproof.NewVerifier(config.proofSettings(), config.Proof.Keys, config.Proof.Checks)
}

func (config NativeCNPGOwnerConfig) proofSettings() dborderproof.Settings {
	cnpg, bao := config.CNPG.Writer.Writer, config.OpenBaoPlan.Identity
	return dborderproof.Settings{
		Scope: config.Registry.Scope, Audience: config.Proof.Audience, ControllerSubjectID: "service_account:" + config.ControllerID,
		CNPGWriter:    dborderproof.Principal{Name: cnpg.Username, UID: cnpg.UID},
		BindingWriter: dborderproof.Principal{Name: bao.Principal, UID: bao.UID},
		ClusterID:     config.Registry.ClusterID, NamespaceUID: config.Registry.NamespaceUID, Vault: config.Registry.Vault,
		EnvironmentScoped: config.Registry.EnvironmentScoped,
	}
}

type nativeCNPGPorts struct {
	registry        *dborderowner.Store
	fence           *dborderowner.EffectFence
	effectsRegistry *dborderowner.EffectRegistry
	reconciler      *dbordereffect.CNPGReconciler
	observer        *dbordereffect.CNPGCreateObserver
	admission       http.Handler
	target          orderTarget
}

func (config NativeCNPGOwnerConfig) open(ctx context.Context, plan *NativePlan, proof *dborderproof.Verifier,
	issuance func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error),
) (*nativeCNPGPorts, error) {
	owner := config.Registry
	target, err := bindOrderTarget(config.Targets, owner.Scope, config.ControllerID, config.ControllerHomeAccountID, config.InstallationWorkload)
	if err != nil {
		return nil, err
	}
	owner.VerifyAdmission = proof.VerifyAdmission
	owner.VerifyResources = proof.VerifyResources
	owner.VerifyPublication = proof.VerifyPublication
	registry, err := dborderowner.Open(ctx, config.Database, owner, config.WAL)
	if err != nil {
		return nil, err
	}
	ports, err := openNativeCNPGPorts(ctx, config.CNPG, registry, plan, proof, dborderowner.EffectVerifiers{
		MaxPermitLifetime: config.MaxPermit, CurrentPlan: plan.CurrentPlan, VerifyPermit: proof.VerifyPermit,
		VerifyBindingIssuance: issuance, VerifyOutcome: proof.VerifyOutcome, VerifyClose: proof.VerifyClose,
	})
	if err != nil {
		registry.Close()
		return nil, err
	}
	ports.target = target
	return ports, nil
}

func openNativeCNPGPorts(ctx context.Context, cnpg NativeCNPGAuthorities, registry *dborderowner.Store, plan *NativePlan,
	proof *dborderproof.Verifier, verifiers dborderowner.EffectVerifiers,
) (*nativeCNPGPorts, error) {
	fence, err := dborderowner.OpenEffectFence(ctx, registry, verifiers)
	if err != nil {
		return nil, err
	}
	effects, err := dborderowner.NewEffectRegistry(fence, proof.VerifyEffectCorrelation)
	if err != nil {
		return nil, err
	}
	resolveTarget, err := plan.CreatePlanResolver(fence.FindFrozenPlan)
	if err != nil {
		return nil, err
	}
	reconciler, observer, admission, err := openNativeCNPG(cnpg, fence, plan, resolveTarget)
	if err != nil {
		return nil, err
	}
	return &nativeCNPGPorts{registry: registry, fence: fence, effectsRegistry: effects, reconciler: reconciler, observer: observer, admission: admission}, nil
}
