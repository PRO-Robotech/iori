// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ScopedDeploymentReadback performs the installed physical owner reads for the
// opened observation. It checks the individual owner results and constructs the
// current approval from those results, returning the approval with their signed
// outcomes. It returns exactly ErrApprovalDenied for a confirmed denial by an
// owner. Keep the verified request and its OAuth identity in-process.
type ScopedDeploymentReadback func(context.Context, workloadobservation.GuardObservation, workloadgrant.Request) (
	*DeliveryApproval, []workloadobservation.ObservationOutcome, error)

// NewScopedDeploymentGuardDriver combines a configured coordinator and its
// installed readback into the observer for an explicitly selected Deployment route.
func NewScopedDeploymentGuardDriver(coordinator *workloadobservation.GuardCoordinator, readback ScopedDeploymentReadback) (ScopedGuardObserve, error) {
	if coordinator == nil || readback == nil {
		return nil, ErrApprovalUnavailable
	}
	return scopedDeploymentGuardDriver(coordinator, readback), nil
}

type scopedDeploymentCoordinator interface {
	Begin(context.Context, workloadgrant.Request, string) (workloadobservation.GuardObservation, error)
	SealAndCheckTarget(context.Context, workloadobservation.GuardObservation, []workloadobservation.ObservationOutcome) (bool, error)
}

func scopedDeploymentGuardDriver(coordinator scopedDeploymentCoordinator, readback ScopedDeploymentReadback) ScopedGuardObserve {
	return func(ctx context.Context, req workloadgrant.Request, proofDigest string) (ScopedGuardVerdict, error) {
		if ctx == nil {
			return 0, ErrApprovalUnavailable
		}
		ctx, cancel := context.WithDeadline(ctx, req.Deadline)
		defer cancel()
		live := func() bool { return ctx.Err() == nil && time.Now().Before(req.Deadline) }
		if !live() {
			return 0, ErrApprovalUnavailable
		}
		observation, err := coordinator.Begin(ctx, req, proofDigest)
		if err != nil || !live() {
			return 0, ErrApprovalUnavailable
		}

		readRequest := req
		readRequest.Keys = slices.Clone(req.Keys)
		readRequest.DatabaseBindingDigests = slices.Clone(req.DatabaseBindingDigests)
		current, outcomes, err := readback(ctx, observation, readRequest)
		if !live() {
			return 0, ErrApprovalUnavailable
		}
		if err == ErrApprovalDenied {
			return ScopedGuardDenied, nil
		}
		if err != nil || current == nil {
			return 0, ErrApprovalUnavailable
		}

		matchesTarget, err := coordinator.SealAndCheckTarget(ctx, observation, outcomes)
		if err != nil || !live() {
			return 0, ErrApprovalUnavailable
		}
		if !matchesTarget || !matchesWorkloadReadApproval(req, current) {
			return ScopedGuardDenied, nil
		}
		return ScopedGuardConfirmed, nil
	}
}
