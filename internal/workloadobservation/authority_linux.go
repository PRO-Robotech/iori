// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"reflect"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// VerifiedLaunchAuthority resolves the current approved profile and an
// independently checked native profile under an open fence. Use
// the installation's distinct credentials for GetTarget and both plan reads.
type VerifiedLaunchAuthority struct {
	Targets  *controllertarget.Client
	Plans    *effectreadback.WorkloadPlanClient
	Profiles effectreadback.WorkloadProfileReader
}

func (a VerifiedLaunchAuthority) ReadActiveLaunch(ctx context.Context, key workloadfence.Key,
	componentID, profileHint string,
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
	slot := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	planQuery := effectreadback.WorkloadPlanQuery{Scope: scope, ComponentID: componentID, ProtectedTargets: protected}
	profileQuery := effectreadback.WorkloadProfileQuery{InstallationID: key.InstallationID, Scope: scope, Target: slot,
		ComponentID: componentID, ProfileID: profileHint}
	var plan, live *effectreadback.WorkloadPlan
	readPlan := func(ctx context.Context) error {
		var err error
		plan, err = a.Plans.ReadWorkloadPlan(ctx, planQuery)
		if err != nil || plan == nil || plan.Scope != scope || plan.Target != slot || plan.ComponentID != componentID {
			return ErrLaunchUnavailable
		}
		return nil
	}
	readProfile := func(ctx context.Context) error {
		var err error
		live, err = a.Profiles.ReadWorkloadProfile(ctx, profileQuery)
		return err
	}
	if profileHint == "" {
		if err := readPlan(ctx); err != nil {
			return nil, nil, ErrLaunchUnavailable
		}
		profileQuery.ProfileID = plan.ProfileID
		if err := readProfile(ctx); err != nil {
			return nil, nil, ErrLaunchUnavailable
		}
	} else {
		// The opening observation supplies only the selector. Both
		// independently authenticated owners must confirm the fresh target.
		proofs, reading := errgroup.WithContext(ctx)
		proofs.Go(func() error { return readPlan(reading) })
		proofs.Go(func() error { return readProfile(reading) })
		if err := proofs.Wait(); err != nil {
			return nil, nil, ErrLaunchUnavailable
		}
	}
	if ctx.Err() != nil || !sameApprovedPlan(plan, live) {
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
