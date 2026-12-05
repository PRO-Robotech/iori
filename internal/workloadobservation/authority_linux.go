// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"reflect"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// VerifiedLaunchAuthority resolves the current approved profile and then
// obtains an independently checked native profile under an open fence. Use
// the installation's distinct credentials for GetTarget and both plan reads.
type VerifiedLaunchAuthority struct {
	Targets  *controllertarget.Client
	Plans    *effectreadback.WorkloadPlanClient
	Profiles effectreadback.WorkloadProfileReader
}

func (a VerifiedLaunchAuthority) ReadActiveLaunch(ctx context.Context, key workloadfence.Key,
	componentID string,
) (*ioriv1.ControllerTarget, *effectreadback.WorkloadPlan, error) {
	if a.Targets == nil || a.Plans == nil || a.Profiles == nil {
		return nil, nil, ErrLaunchUnavailable
	}
	target, err := a.Targets.GetTarget(ctx, key.Address.EnvironmentID)
	if err != nil {
		return nil, nil, ErrLaunchUnavailable
	}
	summary := target.GetTarget()
	address := summary.GetAddress()
	if target.GetPlanState() != "usable" || summary.GetMode() != "active" ||
		address.GetAccountId() != key.Address.AccountID || address.GetProjectId() != key.Address.ProjectID ||
		address.GetApplicationId() != key.Address.ApplicationID || address.GetEnvironmentId() != key.Address.EnvironmentID {
		return nil, nil, ErrLaunchUnavailable
	}
	protected := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		protected = append(protected, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	scope := statusevidence.Scope{Address: key.Address, AssignmentGeneration: summary.GetGeneration(), SpecRevision: summary.GetRevision(),
		ProtectedTargetsDigest: target.GetProtectedTargetsDigest()}
	plan, err := a.Plans.ReadWorkloadPlan(ctx, effectreadback.WorkloadPlanQuery{
		Scope: scope, ComponentID: componentID, ProtectedTargets: protected,
	})
	slot := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	if err != nil || plan == nil || plan.Scope != scope || plan.Target != slot || plan.ComponentID != componentID {
		return nil, nil, ErrLaunchUnavailable
	}
	live, err := a.Profiles.ReadWorkloadProfile(ctx, effectreadback.WorkloadProfileQuery{
		InstallationID: key.InstallationID, Scope: scope, Target: slot, ComponentID: componentID, ProfileID: plan.ProfileID,
	})
	if err != nil || !sameApprovedPlan(plan, live) {
		return nil, nil, ErrLaunchUnavailable
	}
	return target, live, nil
}

func sameApprovedPlan(approved, live *effectreadback.WorkloadPlan) bool {
	if approved == nil || live == nil || approved.SnapshotID == "" {
		return false
	}
	// The approved plan owner derives SnapshotID from the canonical approval
	// and orders both binding lists by slot. The reader preserves that order.
	// Compare the entire decoded approval independently of response clocks.
	first, second := *approved, *live
	first.MeasuredAt, first.ReadAt = time.Time{}, time.Time{}
	second.MeasuredAt, second.ReadAt = time.Time{}, time.Time{}
	return reflect.DeepEqual(first, second)
}
