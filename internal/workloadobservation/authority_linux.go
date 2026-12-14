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

func (a VerifiedLaunchAuthority) ObserveActiveLaunch(ctx context.Context, key workloadfence.Key,
	componentID, profileHint string, observe func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error,
) error {
	if a.Targets == nil || a.Plans == nil || a.Profiles == nil || observe == nil {
		return ErrLaunchUnavailable
	}
	target, err := a.Targets.GetTarget(ctx, key.Address.EnvironmentID)
	if err != nil {
		return ErrLaunchUnavailable
	}
	summary := target.GetTarget()
	address := summary.GetAddress()
	if target.GetPlanState() != "usable" || summary.GetMode() != "active" ||
		address.GetAccountId() != key.Address.AccountID || address.GetProjectId() != key.Address.ProjectID ||
		address.GetApplicationId() != key.Address.ApplicationID || address.GetEnvironmentId() != key.Address.EnvironmentID {
		return ErrLaunchUnavailable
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
	readPlan := func(ctx context.Context) (*effectreadback.WorkloadPlan, error) {
		plan, err := a.Plans.ReadWorkloadPlan(ctx, planQuery)
		if err != nil || plan == nil || plan.Scope != scope || plan.Target != slot || plan.ComponentID != componentID ||
			(profileHint != "" && plan.ProfileID != profileHint) {
			return nil, ErrLaunchUnavailable
		}
		return plan, nil
	}
	readProfile := func(ctx context.Context) (*effectreadback.WorkloadPlan, error) {
		return a.Profiles.ReadWorkloadProfile(ctx, profileQuery)
	}
	if profileHint == "" {
		if current, ok := a.Profiles.(effectreadback.CurrentWorkloadProfileReader); ok {
			live, err := corroborateCurrentLaunch(ctx, readPlan, func(ctx context.Context) (*effectreadback.WorkloadPlan, error) {
				return current.ReadCurrentWorkloadProfile(ctx, profileQuery)
			})
			if err != nil {
				return err
			}
			return observe(ctx, target, live)
		}
		plan, err := readPlan(ctx)
		if err != nil {
			return ErrLaunchUnavailable
		}
		profileQuery.ProfileID = plan.ProfileID
		live, err := readProfile(ctx)
		if err != nil || ctx.Err() != nil || !sameApprovedPlan(plan, live) {
			return ErrLaunchUnavailable
		}
		return observe(ctx, target, live)
	}
	return observeCorroboratedLaunch(ctx, readPlan, readProfile, func(ctx context.Context, plan *effectreadback.WorkloadPlan) error {
		return observe(ctx, target, plan)
	})
}

// Neither independent opening read may start an observation on its own.
func corroborateCurrentLaunch(ctx context.Context,
	readApproved, readLive func(context.Context) (*effectreadback.WorkloadPlan, error),
) (*effectreadback.WorkloadPlan, error) {
	var approved, live *effectreadback.WorkloadPlan
	proofs, reading := errgroup.WithContext(ctx)
	proofs.Go(func() error {
		var err error
		approved, err = readApproved(reading)
		if err != nil || approved == nil {
			return ErrLaunchUnavailable
		}
		return nil
	})
	proofs.Go(func() error {
		var err error
		live, err = readLive(reading)
		if err != nil || live == nil {
			return ErrLaunchUnavailable
		}
		return nil
	})
	if proofs.Wait() != nil || ctx.Err() != nil || !sameApprovedPlan(approved, live) {
		return nil, ErrLaunchUnavailable
	}
	return live, nil
}

// The opening profile is only a selector. Start the closing observation with
// the freshly authenticated approval, and release the result only when the
// independent live reader corroborates that complete approval.
func observeCorroboratedLaunch(ctx context.Context,
	readApproved, readLive func(context.Context) (*effectreadback.WorkloadPlan, error),
	observe func(context.Context, *effectreadback.WorkloadPlan) error,
) error {
	approval := make(chan *effectreadback.WorkloadPlan, 1)
	proofs, reading := errgroup.WithContext(ctx)
	proofs.Go(func() error {
		approved, err := readApproved(reading)
		if err != nil || approved == nil || reading.Err() != nil {
			return ErrLaunchUnavailable
		}
		approval <- approved
		return observe(reading, approved)
	})
	proofs.Go(func() error {
		live, err := readLive(reading)
		if err != nil || live == nil {
			return ErrLaunchUnavailable
		}
		select {
		case approved := <-approval:
			if sameApprovedPlan(approved, live) {
				return nil
			}
		case <-reading.Done():
		}
		return ErrLaunchUnavailable
	})
	if proofs.Wait() != nil || ctx.Err() != nil {
		return ErrLaunchUnavailable
	}
	return nil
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
