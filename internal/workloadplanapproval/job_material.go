// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NewJobMaterialFactory pins the ordinary Job's public delivery metadata and
// reuses the independent ConfigMap readback. A Job has its own renderer and
// accepts only normal config and secret bindings in this profile.
func NewJobMaterialFactory(cfg MaterialConfig, renderer *deploymentrender.JobRenderer) (*MaterialFactory, error) {
	if renderer == nil || cfg.Renderer != nil || len(cfg.DatabaseMounts) != 0 {
		return nil, jobledger.ErrInvalid
	}
	factory, err := newMaterialFactory(cfg, "jobs")
	if err != nil {
		return nil, jobledger.ErrInvalid
	}
	factory.jobRenderer = renderer
	return factory, nil
}

// PrepareJob builds the immutable material for a Job definition obtained from
// its current assignment authority. The caller separately confirms the
// applied ACL and publishes material through an authorized writer.
func (f *MaterialFactory) PrepareJob(ctx context.Context, query controllertarget.JobPlanQuery) (effectreadback.WorkloadPlan, DeliveryConfigMap, error) {
	var plan effectreadback.WorkloadPlan
	if f == nil || f.jobRenderer == nil || ctx == nil || ctx.Err() != nil {
		return plan, DeliveryConfigMap{}, jobledger.ErrInvalid
	}
	cfg, gate, key := f.config, query.Gate, query.Key
	scope := jobledger.Scope{InstallationID: cfg.Key.InstallationID, OwnerID: cfg.Key.OwnerID,
		TargetID: cfg.Key.TargetID, Address: cfg.Key.Address}
	if !gate.Open || gate.Scope != scope || key.InstallationID != scope.InstallationID || key.Address != scope.Address ||
		key.ComponentID != cfg.ComponentID || len(query.ProtectedTargets) != 1 || query.ProtectedTargets[0] != f.target {
		return plan, DeliveryConfigMap{}, jobledger.ErrDenied
	}
	current := query.Current.GetSpec()
	components := current.GetComponents()
	if len(current.GetDatabaseRequests()) != 0 || len(components) != 1 || components[0].GetKind() != "job" ||
		components[0].GetComponentId() != cfg.ComponentID || components[0].GetRunKey() != key.RunKey {
		return plan, DeliveryConfigMap{}, jobledger.ErrDenied
	}
	if !f.matchesJobMigration(query) {
		return plan, DeliveryConfigMap{}, jobledger.ErrDenied
	}
	target := &ioriv1.ControllerTarget{Current: query.Current}
	plan = f.newPlan()
	plan.Scope = statusevidence.Scope{Address: key.Address, AssignmentGeneration: gate.Pair.Generation,
		SpecRevision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest}
	var err error
	plan.Bindings, plan.Render, err = deploymentrender.ResolveNativeBindings(key.Address, cfg.ComponentID, cfg.Vault, nil,
		target, nil, f.deliveryScope(gate.Pair.Generation, gate.Pair.Revision, ""))
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	plan.LaunchPlanDigest, err = f.jobRenderer.DeriveNativeLaunchPlan(ctx, query, deploymentrender.NativeLaunchInputs{
		Bindings: plan.Bindings, Render: plan.Render, SubjectTokenAudience: cfg.SubjectTokenAudience, JobMigration: f.migrationSelection(),
		FederationTokenAudience: cfg.FederationTokenAudience, VaultAudience: cfg.VaultAudience,
	})
	if err != nil {
		return effectreadback.WorkloadPlan{}, DeliveryConfigMap{}, err
	}
	return f.seal(plan)
}
