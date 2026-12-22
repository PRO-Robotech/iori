// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// WorkloadFenceQuery identifies the exact protected scope and installed target.
type WorkloadFenceQuery struct {
	InstallationID string
	Scope          statusevidence.Scope
	Target         store.FenceTarget
}

// WorkloadFenceObservation represents an open fence for the requested scope.
// SnapshotID, MeasuredAt, and ReadAt come from the protected effect owner.
type WorkloadFenceObservation struct {
	InventoryDigest string
	SnapshotID      string
	MeasuredAt      time.Time
	ReadAt          time.Time
	// WorkloadIdentity is populated by installation fence readers.
	WorkloadIdentity workloadfence.WorkloadIdentity
}

type WorkloadFenceClient struct {
	upstream *WorkloadPlanClient
}

// NewWorkloadFenceClient pins a read-only credential and the protected effect
// owner's mTLS endpoint. The owner supplies the authoritative fence evidence.
func NewWorkloadFenceClient(config WorkloadPlanConfig) (*WorkloadFenceClient, error) {
	upstream, err := NewWorkloadPlanClient(config)
	if err != nil {
		return nil, err
	}
	return &WorkloadFenceClient{upstream: upstream}, nil
}

// ReadWorkloadFence requires a fresh open fence with the exact generation and
// revision and no unresolved effects.
func (c *WorkloadFenceClient) ReadWorkloadFence(ctx context.Context, query WorkloadFenceQuery) (WorkloadFenceObservation, error) {
	if c == nil || c.upstream == nil {
		return WorkloadFenceObservation{}, errOwnerConfig
	}
	if query.InstallationID != c.upstream.installation || query.Target != c.upstream.target {
		return WorkloadFenceObservation{}, errUnresolvedTarget
	}
	scope, err := newWireFenceScope(query.InstallationID, query.Scope)
	if err != nil {
		return WorkloadFenceObservation{}, err
	}
	return c.upstream.readOpenWorkloadFence(ctx, scope)
}

type profileFenceData struct {
	InstalledFence   fenceData                       `json:"installedFence"`
	State            string                          `json:"state"`
	InventoryDigest  string                          `json:"inventoryDigest"`
	UnresolvedCount  *int                            `json:"unresolvedCount"`
	WorkloadIdentity *workloadfence.WorkloadIdentity `json:"workloadIdentity,omitempty"`
}

func (c *WorkloadPlanClient) readOpenWorkloadFence(ctx context.Context, scope wireScope) (WorkloadFenceObservation, error) {
	started := time.Now()
	result, err := c.readItem(ctx, scope, "fence", struct{}{})
	if err != nil {
		return WorkloadFenceObservation{}, err
	}
	return decodeOpenWorkloadFence(ctx, result, scope, started)
}

func decodeOpenWorkloadFence(ctx context.Context, result wireResult, scope wireScope, started time.Time) (WorkloadFenceObservation, error) {
	value := result.Value
	if result.Result != statusevidence.Confirmed || value == nil || value.ValidFrom != nil || value.ValidThrough != nil {
		return WorkloadFenceObservation{}, errOwnerUnavailable
	}
	var data profileFenceData
	if decodeObject(value.Data, &data) != nil || data.State != "open" || data.UnresolvedCount == nil || *data.UnresolvedCount != 0 ||
		data.InstalledFence.Generation != scope.AssignmentGeneration || data.InstalledFence.Revision == nil ||
		*data.InstalledFence.Revision != scope.SpecRevision {
		return WorkloadFenceObservation{}, errOwnerUnavailable
	}
	observation := WorkloadFenceObservation{
		InventoryDigest: data.InventoryDigest,
		SnapshotID:      value.SnapshotID,
		MeasuredAt:      value.MeasuredAt.Time,
		ReadAt:          value.ReadAt.Time,
	}
	if data.WorkloadIdentity != nil {
		if !data.WorkloadIdentity.Valid() {
			return WorkloadFenceObservation{}, errOwnerUnavailable
		}
		observation.WorkloadIdentity = *data.WorkloadIdentity
	}
	return checkFreshWorkloadFence(ctx, observation, started)
}

// CheckFreshWorkloadFence checks observations on either side of the Iori API boundary.
func CheckFreshWorkloadFence(ctx context.Context, observation WorkloadFenceObservation, started time.Time) (WorkloadFenceObservation, error) {
	return checkFreshWorkloadFence(ctx, observation, started)
}

func checkFreshWorkloadFence(ctx context.Context, observation WorkloadFenceObservation, started time.Time) (WorkloadFenceObservation, error) {
	const clockTolerance = 5 * time.Second
	if ctx == nil || ctx.Err() != nil || !wireDigestPattern.MatchString(observation.InventoryDigest) ||
		!wireIDPattern.MatchString(observation.SnapshotID) || observation.MeasuredAt.IsZero() ||
		observation.ReadAt.Before(observation.MeasuredAt) ||
		observation.ReadAt.Before(started.Add(-clockTolerance)) || observation.ReadAt.After(time.Now().Add(clockTolerance)) {
		return WorkloadFenceObservation{}, errOwnerUnavailable
	}
	return observation, nil
}
