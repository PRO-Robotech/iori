// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (p *initialWorkloadPlacement) planInitialJob(ctx context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	if query.Address.AccountID == p.config.AccountID || query.ControllerSubjectID != p.config.ControllerID || query.Generation != 1 {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	component := store.InitialJobComponent(query.Current)
	plan := service.AssignmentPlan{
		Address: query.Address, ControllerSubjectID: query.ControllerSubjectID, Generation: query.Generation, Revision: query.Revision,
		InitialJobComponent: component, ControllerHomeAccountID: p.config.AccountID,
	}
	targets := []store.FenceTarget{p.jobTarget}
	valid := p.jobTarget.TargetID != "" && component != "" && len(query.RouteRetirements) == 0 &&
		len(query.WorkloadRetirements) == 0 && !query.MoreWorkloadRetirements
	if query.Latest != nil {
		if !valid || query.Latest.InitialWorkloadPlacement || query.Latest.InitialJobComponent != component ||
			query.Latest.ControllerHomeAccountID != p.config.AccountID || query.PinnedTargetsDigest != p.jobTargetsDigest ||
			!slices.Equal(query.Latest.Targets, targets) {
			plan.Outdated = true
			plan.Targets = []store.FenceTarget{}
			return plan, nil
		}
	} else if !valid {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	available, err := p.config.ControllerAvailable(ctx)
	if err != nil || !available || ctx.Err() != nil {
		return service.AssignmentPlan{}, errAssignmentPlan
	}
	plan.Targets = targets
	return plan, nil
}

func (p *initialWorkloadPlacement) resolveInitialJob(scope wireScope, request statusevidence.ReadRequest) ([]TargetSelection, error) {
	if p.jobTarget.TargetID == "" || request.InitialWorkloadPlacement || scope.Address.AccountID == p.config.AccountID ||
		scope.AssignmentGeneration != 1 || scope.ProtectedTargetsDigest != p.jobTargetsDigest || len(request.Items) != 1 {
		return nil, errUnresolvedTarget
	}
	item := request.Items[0]
	if item.Kind != statusevidence.KindJob || item.ComponentID != request.InitialJobComponent {
		return nil, errUnresolvedTarget
	}
	if _, err := selectorFor(item, request.Scope.SpecRevision); err != nil {
		return nil, err
	}
	return []TargetSelection{{ItemID: item.ID, Target: p.jobTarget}}, nil
}
