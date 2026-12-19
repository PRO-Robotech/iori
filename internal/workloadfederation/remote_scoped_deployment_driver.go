// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"slices"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// RemoteScopedDeploymentCoordinator opens an observation for the signed
// workload proof and closes that same window over the signed owner outcomes.
type RemoteScopedDeploymentCoordinator interface {
	Begin(context.Context, string) (workloadobservation.GuardOpenings, error)
	Seal(context.Context, string, []workloadobservation.ObservationOutcome) (bool, error)
}

// RemoteScopedDeploymentReadback performs the installed physical reads for the
// authenticated opening and verifies the complete typed results. The signed
// batch remains in the Guard, which sends each owner only its addressed
// evidence and the original compact proof. The callback constructs the
// approval and signed outcomes, or returns ErrApprovalDenied for a live denial.
type RemoteScopedDeploymentReadback func(ctx context.Context, opening workloadobservation.VerifiedGuardOpenings,
	signed workloadobservation.GuardOpenings, req workloadgrant.Request, compactProof string,
) (*DeliveryApproval, []workloadobservation.ObservationOutcome, error)

// NewRemoteScopedDeploymentGuardDriver installs the complete scoped Deployment
// observer for a route that has authenticated the original proof and credential.
func NewRemoteScopedDeploymentGuardDriver(coordinator RemoteScopedDeploymentCoordinator,
	verifier *workloadobservation.ObservationOpeningVerifier, readback RemoteScopedDeploymentReadback,
) (RemoteScopedGuardObserve, error) {
	if !installedApprovalReaders(coordinator, verifier, readback) {
		return nil, ErrApprovalUnavailable
	}
	return func(ctx context.Context, req workloadgrant.Request, compact string) (ScopedGuardVerdict, error) {
		proofDigest, ok := compactWorkloadProofDigest(compact)
		if ctx == nil || !ok {
			return 0, ErrApprovalUnavailable
		}
		ctx, cancel := context.WithDeadline(ctx, req.Deadline)
		defer cancel()
		if ctx.Err() != nil {
			return 0, ErrApprovalUnavailable
		}

		guardtiming.Enter(ctx, guardtiming.Begin)
		signed, err := coordinator.Begin(metadata.NewOutgoingContext(ctx, nil), compact)
		if err != nil || ctx.Err() != nil {
			return 0, ErrApprovalUnavailable
		}
		guardtiming.Enter(ctx, guardtiming.VerifyOpening)
		signed.Openings = slices.Clone(signed.Openings)
		signed.RenderTarget = slices.Clone(signed.RenderTarget)
		opening, err := verifier.VerifyGuardOpeningsForRequest(time.Now(), signed, req, proofDigest)
		if err != nil || !completeDeploymentGuard(opening) {
			return 0, ErrApprovalUnavailable
		}

		deadline := opening.Deadline()
		ctx, finish := context.WithDeadline(ctx, deadline)
		defer finish()
		live := func() bool { return ctx.Err() == nil && time.Now().Before(deadline) }
		if !live() {
			return 0, ErrApprovalUnavailable
		}
		readRequest := req
		readRequest.Keys = slices.Clone(req.Keys)
		readRequest.DatabaseBindingDigests = slices.Clone(req.DatabaseBindingDigests)
		current, outcomes, err := readback(ctx, opening, signed, readRequest, compact)
		if !live() {
			return 0, ErrApprovalUnavailable
		}
		if err == ErrApprovalDenied {
			return ScopedGuardDenied, nil
		}
		if err != nil || current == nil {
			return 0, ErrApprovalUnavailable
		}

		guardtiming.Enter(ctx, guardtiming.VerifyOutcomes)
		outcomes = slices.Clone(outcomes)
		if opening.VerifyOutcomes(time.Now(), outcomes) != nil || !live() {
			return 0, ErrApprovalUnavailable
		}
		matchesApproval := matchesWorkloadReadApproval(req, current)
		guardtiming.Enter(ctx, guardtiming.Seal)
		matchesTarget, err := coordinator.Seal(metadata.NewOutgoingContext(ctx, nil), signed.CloseHandle, outcomes)
		if err != nil || !live() {
			return 0, ErrApprovalUnavailable
		}
		if !matchesTarget || !matchesApproval {
			return ScopedGuardDenied, nil
		}
		return ScopedGuardConfirmed, nil
	}, nil
}

// The guard role contributes live Pod provenance. The installed readback also
// checks the exact selectors and typed metadata for every configured step.
func completeDeploymentGuard(opening workloadobservation.VerifiedGuardOpenings) bool {
	required := map[workloadobservation.ReceiptRole]struct{}{
		workloadobservation.ReceiptEffectRole:     {},
		workloadobservation.ReceiptPlanRole:       {},
		workloadobservation.ReceiptProfileRole:    {},
		workloadobservation.ReceiptProjectionRole: {},
		workloadobservation.ReceiptGuardRole:      {},
	}
	for index := range opening.Len() {
		step, ok := opening.Step(uint16(index + 1))
		if !ok {
			return false
		}
		delete(required, step.Owner().Role)
	}
	return len(required) == 0
}
