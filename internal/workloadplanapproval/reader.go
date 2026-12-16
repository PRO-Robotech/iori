// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type ReaderConfig struct {
	Key                    workloadfence.Key
	ComponentID, ProfileID string
	Fence                  effectreadback.WorkloadFenceReader
	Material               effectreadback.WorkloadProfileVerifier
	Store                  effectreadback.ApprovedWorkloadPlanReader
}

// Reader reads the approved plan for one installed slot. It has no publication
// or ACL authority.
type Reader struct {
	config ReaderConfig
	target store.FenceTarget
}

func NewReader(config ReaderConfig) (*Reader, error) {
	key, address := config.Key, config.Key.Address
	if !jwsv1.ValidID(key.InstallationID) || !jwsv1.ValidID(key.OwnerID) || !jwsv1.ValidID(key.TargetID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(config.ComponentID) || !jwsv1.ValidID(config.ProfileID) ||
		config.Fence == nil || config.Material == nil || config.Store == nil {
		return nil, workloadfence.ErrInvalid
	}
	return &Reader{config: config, target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}, nil
}

func (r *Reader) ReadWorkloadPlan(ctx context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || query.Scope.Address != r.config.Key.Address ||
		query.ComponentID != r.config.ComponentID || (query.ProfileID != "" && query.ProfileID != r.config.ProfileID) {
		return nil, workloadfence.ErrInvalid
	}
	targets, digest, ok := store.CanonicalFenceTargets(query.ProtectedTargets)
	if !ok || digest != query.Scope.ProtectedTargetsDigest || !slices.Contains(targets, r.target) {
		return nil, workloadfence.ErrInvalid
	}
	selection := effectreadback.WorkloadProfileQuery{InstallationID: r.config.Key.InstallationID, Scope: query.Scope,
		Target: r.target, ComponentID: query.ComponentID, ProfileID: r.config.ProfileID}
	snapshot, err := effectreadback.ReadFencedApprovedWorkloadPlan(ctx, selection, r.config.Store, r.config.Material,
		r.config.Fence.ReadWorkloadFence,
		func(ctx context.Context, q effectreadback.WorkloadFenceQuery, _ effectreadback.WorkloadPlanMaterialObservation) (effectreadback.WorkloadFenceObservation, error) {
			return r.config.Fence.ReadWorkloadFence(ctx, q)
		},
	)
	if err != nil || snapshot == nil {
		return nil, err
	}
	return snapshot.Plan()
}
