// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/scopedprojection"
	"github.com/PRO-Robotech/iori/internal/scopedruntime"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedRemoteDeployment struct {
	Effect     ReadOwner       `json:"effect"`
	Projection ReadOwner       `json:"projection"`
	Pod        scopedRemotePod `json:"pod"`
}

type scopedDeploymentReadback struct {
	layout        workloadobservation.DeploymentOpeningLayout
	effect        *scopedeffect.Client
	before, after *scopedprojection.Client
	pod           *scopedruntime.PodObserver
}

func (cfg vaultWorkloadRouteConfiguration) openScopedDeploymentReadback(endpoint vaultkv.Endpoint, openings *workloadobservation.ObservationOpeningVerifier,
	proofs *workloadgrant.Verifier, key workloadfence.Key, claims scopedruntime.PodClaimClient,
	effectTLS, projectionTLS ownerhttp.Config, installedPlan workloadobservation.PlanOpeningLayout, installedProfile uint16,
	reservedPeers, reservedKeys []string,
) (ScopedDeploymentAfterProfileReadback, func(), error) {
	installed := cfg.ScopedObservation.Deployment
	layout, ok := openings.DeploymentOpeningLayout()
	if !ok || layout.Plan != installedPlan || layout.Profile != installedProfile ||
		int(layout.Pod) != installed.Pod.Step || slices.Contains(reservedPeers, layout.Owners.Pod.Identity) {
		return nil, nil, errors.New("remote Guard requires the complete installed Deployment observation graph")
	}
	effect, err := scopedeffect.NewClient(scopedeffect.ClientConfig{
		Transport: effectTLS, Key: key, OwnerURI: layout.Owners.Effect.Identity, Openings: openings,
	})
	if err != nil {
		return nil, nil, err
	}
	projection := func(leaf workloadobservation.DeploymentProjectionOpeningLayout) (*scopedprojection.Client, error) {
		return scopedprojection.NewClient(scopedprojection.ClientConfig{
			Transport: projectionTLS,
			Scope: scopedprojection.ScopeConfig{
				Key: key, OwnerURI: layout.Owners.Projection.Identity, Vault: endpoint,
				Proofs: proofs, Openings: openings,
				Layout: scopedprojection.Layout{Projection: leaf.Projection,
					Before: scopedprojection.PhaseLayout(leaf.Before), After: scopedprojection.PhaseLayout(leaf.After)},
			},
		})
	}
	before, err := projection(layout.BeforeProjection)
	if err != nil {
		return nil, nil, err
	}
	after, err := projection(layout.AfterProjection)
	if err != nil {
		return nil, nil, err
	}
	pod, closePod, err := installed.Pod.open(cfg.Observation, key, cfg.KanameIssuer, cfg.Timeout.Value(),
		proofs, openings, claims, reservedKeys...)
	if err != nil {
		return nil, nil, err
	}
	driver := &scopedDeploymentReadback{layout: layout, effect: effect, before: before, after: after, pod: pod}
	return driver.read, closePod, nil
}

func (g *scopedDeploymentReadback) read(ctx context.Context, window workloadobservation.VerifiedGuardOpenings,
	signed workloadobservation.GuardOpenings, req workloadgrant.Request, proof string, plan *scopedplan.Readback,
	profile scopedprofile.Result, profileOutcome workloadobservation.ObservationOutcome,
) (*workloadfederation.DeliveryApproval, []workloadobservation.ObservationOutcome, error) {
	layout, compacts, target := g.layout, signed.Openings, window.Target()
	if plan == nil || !profile.Matches || int(layout.AfterFence) != len(compacts) || len(compacts) != window.Len() {
		return nil, nil, workloadfederation.ErrApprovalUnavailable
	}
	bindings, ok := plan.Plan.DeliveryBindings()
	if !ok {
		return nil, nil, workloadfederation.ErrApprovalDenied
	}
	guardtiming.Enter(ctx, guardtiming.OpeningFence)
	firstFence, firstFenceOutcome, err := g.effect.Read(ctx, compacts[layout.BeforeFence-1], target,
		layout.BeforeFence, []workloadobservation.ObservationOutcome{profileOutcome})
	if err != nil {
		return nil, nil, workloadfederation.ErrApprovalUnavailable
	}
	if firstFence.InventoryDigest != req.Approval.FenceInventoryDigest {
		return nil, nil, workloadfederation.ErrApprovalDenied
	}
	guardtiming.Enter(ctx, guardtiming.ProjectionBefore)
	first, err := g.before.Read(ctx, proof, deploymentProjectionOpenings(compacts, layout.BeforeProjection), target,
		[]workloadobservation.ObservationOutcome{firstFenceOutcome})
	if err != nil {
		return nil, nil, workloadfederation.ErrApprovalUnavailable
	}
	if first == nil || first.Projection.Applied != req.Approval.Projection {
		return nil, nil, workloadfederation.ErrApprovalDenied
	}
	guardtiming.Enter(ctx, guardtiming.Pod)
	pod, err := g.pod.Read(ctx, signed, proof, []workloadobservation.ObservationOutcome{first.Outcome}, plan.Plan)
	if err != nil {
		return nil, nil, err
	}
	if pod == nil {
		return nil, nil, workloadfederation.ErrApprovalUnavailable
	}
	guardtiming.Enter(ctx, guardtiming.ProjectionAfter)
	last, err := g.after.Read(ctx, proof, deploymentProjectionOpenings(compacts, layout.AfterProjection), target,
		[]workloadobservation.ObservationOutcome{pod.Outcome})
	if err != nil {
		return nil, nil, workloadfederation.ErrApprovalUnavailable
	}
	if last == nil || last.Projection != first.Projection {
		return nil, nil, workloadfederation.ErrApprovalDenied
	}
	guardtiming.Enter(ctx, guardtiming.ClosingFence)
	lastFence, lastFenceOutcome, err := g.effect.Read(ctx, compacts[layout.AfterFence-1], target,
		layout.AfterFence, []workloadobservation.ObservationOutcome{last.Outcome})
	if err != nil || ctx.Err() != nil {
		return nil, nil, workloadfederation.ErrApprovalUnavailable
	}
	if lastFence.InventoryDigest != firstFence.InventoryDigest || !lastFence.InstalledAt.Equal(firstFence.InstalledAt) {
		return nil, nil, workloadfederation.ErrApprovalDenied
	}
	approval := req.Approval
	approval.FenceInventoryDigest = lastFence.InventoryDigest
	approval.Projection = last.Projection.Applied
	approval.AuditID = pod.Evidence.AuditID
	approval.PodOwnerUID = string(pod.Evidence.ReplicaSet.UID)
	approval.RootControllerUID = string(pod.Evidence.Deployment.UID)
	outcomes := []workloadobservation.ObservationOutcome{firstFenceOutcome, first.Outcome}
	outcomes = append(outcomes, first.Witnesses...)
	outcomes = append(outcomes, pod.Outcome, last.Outcome)
	outcomes = append(outcomes, last.Witnesses...)
	outcomes = append(outcomes, lastFenceOutcome)
	return &workloadfederation.DeliveryApproval{Approval: approval, Bindings: bindings}, outcomes, nil
}

func deploymentProjectionOpenings(compacts []string, layout workloadobservation.DeploymentProjectionOpeningLayout) scopedprojection.Openings {
	phase := func(plan workloadobservation.DeploymentProjectionPhaseLayout) scopedprojection.PhaseOpenings {
		return scopedprojection.PhaseOpenings{
			Plan: workloadobservation.PlanOpeningSet{
				Before: compacts[plan.Plan.Before-1], Material: compacts[plan.Plan.Material-1], After: compacts[plan.Plan.After-1],
			},
			Profile: compacts[plan.Profile-1], Fence: compacts[plan.Fence-1],
		}
	}
	return scopedprojection.Openings{Projection: compacts[layout.Projection-1], Before: phase(layout.Before), After: phase(layout.After)}
}
