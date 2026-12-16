// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadplanapproval binds a local Deployment plan to its approved
// specification, protected delivery material, applied ACL and durable receipt.
package workloadplanapproval

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// Config binds a local owner to one exact Deployment, canonical
// active target reader, protected material reader and durable plan store.
type Config struct {
	Key                    workloadfence.Key
	ComponentID, ProfileID string
	Targets                workloadfederation.ActiveTargetReader
	Renderer               *deploymentrender.Renderer
	Policy                 PolicyReader
	Fence                  effectreadback.WorkloadFenceReader
	Material               effectreadback.WorkloadProfileVerifier
	Store                  effectreadback.ApprovedWorkloadPlanStore
}

type PolicyReader interface {
	ReadAppliedDigest(context.Context, *effectreadback.WorkloadPlan) (string, error)
}

type Approver struct {
	config Config
	reader *Reader
}

func New(config Config) (*Approver, error) {
	if config.Targets == nil || config.Renderer == nil || config.Policy == nil {
		return nil, workloadfence.ErrInvalid
	}
	reader, err := NewReader(ReaderConfig{Key: config.Key, ComponentID: config.ComponentID, ProfileID: config.ProfileID,
		Fence: config.Fence, Material: config.Material, Store: config.Store})
	if err != nil {
		return nil, err
	}
	return &Approver{config: config, reader: reader}, nil
}

// Approve is the local installation authority entry point. It re-derives the
// launch from the current accepted spec and pinned OCI source, checks independently
// sealed delivery material and the applied ACL, then confirms the owner WAL receipt.
// An empty ACLDigest is filled from the existing verified OpenBao projection.
func (a *Approver) Approve(ctx context.Context, plan effectreadback.WorkloadPlan) (effectreadback.ApprovedWorkloadPlan, error) {
	if a == nil || a.reader == nil || ctx == nil || ctx.Err() != nil || plan.Scope.Address != a.config.Key.Address ||
		plan.Target != a.reader.target || plan.ComponentID != a.config.ComponentID || plan.ProfileID != a.config.ProfileID ||
		plan.DirectDelivery == nil || plan.DirectDelivery.FederationTokenAudience == "" {
		return effectreadback.ApprovedWorkloadPlan{}, workloadfence.ErrInvalid
	}
	if plan.ACLDigest == "" {
		digest, err := a.config.Policy.ReadAppliedDigest(ctx, &plan)
		if err != nil {
			return effectreadback.ApprovedWorkloadPlan{}, err
		}
		plan.ACLDigest = digest
	}
	record, err := effectreadback.NewWorkloadPlanApproval(a.config.Key.InstallationID, plan)
	if err != nil {
		return effectreadback.ApprovedWorkloadPlan{}, err
	}
	return effectreadback.ApproveFencedWorkloadPlan(ctx, record, a.config.Store, a.config.Fence, a.verify)
}

func (a *Approver) verify(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
	target, err := a.config.Targets.GetTarget(ctx, a.config.Key.Address.EnvironmentID)
	if err != nil {
		return false, err
	}
	if _, err := a.config.Renderer.Render(ctx, a.config.Key, target, plan); err != nil {
		return false, err
	}
	matches, err := a.config.Material(ctx, plan)
	if err != nil || !matches {
		return false, err
	}
	digest, err := a.config.Policy.ReadAppliedDigest(ctx, plan)
	return err == nil && digest == plan.ACLDigest, err
}

// ReadWorkloadPlan is a passive local reader for the same immutable approvals.
// An absent plan or material mismatch stays absent until an explicit approval.
func (a *Approver) ReadWorkloadPlan(ctx context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	if a == nil {
		return nil, workloadfence.ErrInvalid
	}
	return a.reader.ReadWorkloadPlan(ctx, query)
}
