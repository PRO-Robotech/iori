// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"bytes"
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// MaterialVerifier confirms the complete protected delivery file set against
// the expected plan. The verifier never returns ConfigMap data to the caller.
type MaterialVerifier interface {
	VerifyDeliveryMaterial(context.Context, kubeobserve.ProfileIdentityQuery, string) (bool, error)
}

// MaterialConfig pins the enrolled identities, Vault endpoint, delivery
// audiences and public owner trust for this slot.
type MaterialConfig struct {
	Key                                           workloadfence.Key
	Identity                                      kubeobserve.ProfileIdentityQuery
	ComponentID, ProfileID, ProfileDigest         string
	SubjectID, ClientID, KanameOrigin             string
	SubjectTokenAudience, FederationTokenAudience string
	VaultAudience                                 string
	Vault                                         vaultkv.Endpoint
	DatabaseMounts                                []string
	OwnerOrigin, OwnerCADigest                    string
	OwnerCA                                       []byte
	Renderer                                      *deploymentrender.Renderer
	Reader                                        MaterialVerifier
}

type MaterialFactory struct {
	config      MaterialConfig
	target      store.FenceTarget
	jobRenderer *deploymentrender.JobRenderer
	migration   *jobMigration
}

func NewMaterialFactory(cfg MaterialConfig) (*MaterialFactory, error) {
	if cfg.Renderer == nil {
		return nil, workloadfence.ErrInvalid
	}
	return newMaterialFactory(cfg, "workloads")
}

func newMaterialFactory(cfg MaterialConfig, kind string) (*MaterialFactory, error) {
	target := store.FenceTarget{Kind: kind, TargetID: cfg.Key.TargetID}
	if cfg.Reader == nil || !jwsv1.ValidID(cfg.Key.OwnerID) || !cfg.deliveryPins(target).valid() {
		return nil, workloadfence.ErrInvalid
	}
	cfg.OwnerCA = bytes.Clone(cfg.OwnerCA)
	cfg.DatabaseMounts = slices.Clone(cfg.DatabaseMounts)
	return &MaterialFactory{config: cfg, target: target}, nil
}

func (cfg MaterialConfig) deliveryPins(target store.FenceTarget) DeliveryMaterialPins {
	return DeliveryMaterialPins{
		InstallationID: cfg.Key.InstallationID, Address: cfg.Key.Address, Target: target, Identity: cfg.Identity,
		ComponentID: cfg.ComponentID, ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest,
		SubjectID: cfg.SubjectID, ClientID: cfg.ClientID, KanameOrigin: cfg.KanameOrigin,
		SubjectTokenAudience: cfg.SubjectTokenAudience, FederationTokenAudience: cfg.FederationTokenAudience,
		VaultAudience: cfg.VaultAudience, Vault: cfg.Vault, DatabaseMounts: cfg.DatabaseMounts,
		OwnerOrigin: cfg.OwnerOrigin, OwnerCADigest: cfg.OwnerCADigest, OwnerCA: cfg.OwnerCA,
	}
}

// DeliveryConfigMap is the immutable object an authorized provisioner can
// create idempotently. It contains delivery metadata and public trust.
type DeliveryConfigMap struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"metadata"`
	Immutable bool              `json:"immutable"`
	Data      map[string]string `json:"data"`
}

// Prepare derives the plan and immutable ConfigMap from the active accepted
// target. The policy authority rechecks the supplied database metadata before
// approval.
func (f *MaterialFactory) Prepare(ctx context.Context, target *ioriv1.ControllerTarget, database []referencemeta.DatabaseWorkloadBinding,
) (effectreadback.WorkloadPlan, DeliveryConfigMap, error) {
	if f == nil || f.config.Renderer == nil || ctx == nil || ctx.Err() != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, workloadfence.ErrInvalid
	}
	cfg := f.config
	plan := f.newPlan()
	var err error
	plan.Bindings, plan.Render, err = deploymentrender.ResolveNativeBindings(cfg.Key.Address, cfg.ComponentID, cfg.Vault, cfg.DatabaseMounts, target, database,
		cfg.deliveryPins(f.target).deliveryScope(target.GetTarget().GetGeneration(), target.GetCurrent().GetRevision(), ""))
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	plan.Scope, plan.LaunchPlanDigest, err = cfg.Renderer.DeriveNativeLaunchPlan(ctx, cfg.Key, target, deploymentrender.NativeLaunchInputs{
		Bindings: plan.Bindings, Render: plan.Render, SubjectTokenAudience: cfg.SubjectTokenAudience,
		FederationTokenAudience: cfg.FederationTokenAudience, VaultAudience: cfg.VaultAudience,
	})
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	return f.seal(plan)
}

func (f *MaterialFactory) newPlan() effectreadback.WorkloadPlan {
	cfg := f.config
	return effectreadback.WorkloadPlan{Target: f.target, ComponentID: cfg.ComponentID, ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest,
		ClusterID: cfg.Identity.ClusterID, NamespaceUID: string(cfg.Identity.NamespaceUID), ServiceAccountUID: string(cfg.Identity.ServiceAccountUID),
		VaultAudience: cfg.VaultAudience}
}

func (f *MaterialFactory) seal(plan effectreadback.WorkloadPlan) (effectreadback.WorkloadPlan, DeliveryConfigMap, error) {
	raw, direct, err := f.material(&plan)
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	plan.DirectDelivery = &direct
	if f.migration != nil {
		plan.JobMigrationApproval = bytes.Clone(f.migration.receipt)
	}
	configMap := DeliveryConfigMap{APIVersion: "v1", Kind: "ConfigMap", Immutable: true, Data: map[string]string{
		workloaddelivery.ConfigFileName: string(raw), workloaddelivery.OwnerCAFileName: string(f.config.OwnerCA),
	}}
	configMap.Metadata.Namespace = f.config.Identity.AccountID
	configMap.Metadata.Name = direct.ConfigMap
	return plan, configMap, nil
}

// Verify rebuilds the plan from its pinned inputs. Only its digest and the
// selected identities are needed by the infrastructure authority.
func (f *MaterialFactory) Verify(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
	if f == nil || ctx == nil || ctx.Err() != nil {
		return false, workloadfence.ErrUnavailable
	}
	_, direct, err := f.material(plan)
	if err != nil || plan.DirectDelivery == nil || *plan.DirectDelivery != direct ||
		(f.migration == nil && plan.JobMigrationApproval != nil) ||
		(f.migration != nil && !bytes.Equal(plan.JobMigrationApproval, f.migration.receipt)) {
		return false, nil
	}
	return f.config.Reader.VerifyDeliveryMaterial(ctx, f.config.Identity, direct.MaterialDigest)
}

func (f *MaterialFactory) material(plan *effectreadback.WorkloadPlan) ([]byte, effectreadback.DirectDeliveryPlan, error) {
	migration := f.migrationSelection()
	if !migration.IsZero() && f.jobRenderer == nil {
		return nil, effectreadback.DirectDeliveryPlan{}, workloadfence.ErrDenied
	}
	return f.config.deliveryPins(f.target).build(plan, migration)
}
