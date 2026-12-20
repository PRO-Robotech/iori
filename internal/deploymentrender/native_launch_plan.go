// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NativeLaunchInputs supplies binding coordinates resolved by the workload
// plan authority from current metadata and the installed delivery audiences.
type NativeLaunchInputs struct {
	// JobMigration is populated only after a separate human approval.
	JobMigration            workloaddelivery.JobMigrationSelection
	Bindings                []statusevidence.Binding
	Render                  []effectreadback.WorkloadRenderBinding
	SubjectTokenAudience    string
	FederationTokenAudience string
	VaultAudience           string
}

// DeriveNativeLaunchPlan computes the digest placed in native delivery material
// before that material is sealed. The plan owner still binds the material and
// its independently verified access profile when it records the approval.
func (r *Renderer) DeriveNativeLaunchPlan(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget,
	input NativeLaunchInputs,
) (statusevidence.Scope, string, error) {
	if r == nil || key != r.config.Key || !input.JobMigration.IsZero() {
		return statusevidence.Scope{}, "", denied("rendering scope does not match the installed Deployment slot")
	}
	if !r.config.ReadOnlyRootFilesystem || r.config.RuntimeClassName == "" || input.Bindings == nil || input.Render == nil ||
		!validAudience(input.VaultAudience) || !workloaddelivery.ValidFederatedAudiences(input.SubjectTokenAudience, input.FederationTokenAudience, input.VaultAudience) {
		return statusevidence.Scope{}, "", denied("invalid native workload delivery profile")
	}
	scope, err := r.activeScope(target)
	if err != nil {
		return statusevidence.Scope{}, "", err
	}
	component, err := r.declaredComponent(target.GetCurrent())
	if err != nil {
		return statusevidence.Scope{}, "", err
	}
	launch, err := r.resolveLaunch(ctx, component, &effectreadback.WorkloadPlan{
		Bindings: input.Bindings, Render: input.Render, VaultAudience: input.VaultAudience,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{
			SubjectTokenAudience: input.SubjectTokenAudience, FederationTokenAudience: input.FederationTokenAudience,
		},
	})
	if err != nil {
		return statusevidence.Scope{}, "", err
	}
	return scope, launch.digest, nil
}
