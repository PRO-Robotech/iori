// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// LocalWorkloadFenceReader exposes the embedded owner's open-fence observation
// for a single installed slot. Holding the owner supplies the in-process
// authority. The owner still checks its live controller and native Deployment.
type LocalWorkloadFenceReader struct {
	owner *workloadfence.Owner
}

var _ WorkloadFenceReader = (*LocalWorkloadFenceReader)(nil)

func NewLocalWorkloadFenceReader(owner *workloadfence.Owner) (*LocalWorkloadFenceReader, error) {
	if owner == nil || !wireIDPattern.MatchString(owner.Key().InstallationID) ||
		!referencePattern.MatchString(owner.Key().TargetID) {
		return nil, errOwnerConfig
	}
	return &LocalWorkloadFenceReader{owner: owner}, nil
}

func (r *LocalWorkloadFenceReader) ReadWorkloadFence(ctx context.Context, query WorkloadFenceQuery) (WorkloadFenceObservation, error) {
	if r == nil || r.owner == nil {
		return WorkloadFenceObservation{}, errOwnerConfig
	}
	key := r.owner.Key()
	if query.InstallationID != key.InstallationID || query.Scope.Address != key.Address ||
		query.Target != (store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) {
		return WorkloadFenceObservation{}, errUnresolvedTarget
	}
	scope, err := newWireFenceScope(query.InstallationID, query.Scope)
	if err != nil {
		return WorkloadFenceObservation{}, err
	}
	if ctx == nil || ctx.Err() != nil {
		return WorkloadFenceObservation{}, errOwnerUnavailable
	}
	started := time.Now()
	observed, err := r.owner.Observe(ctx, workloadfence.Pair{
		Generation: int64(scope.AssignmentGeneration), Revision: int64(scope.SpecRevision), TargetsDigest: scope.ProtectedTargetsDigest,
	})
	if err != nil || observed.State != workloadfence.Open {
		return WorkloadFenceObservation{}, errOwnerUnavailable
	}
	return checkFreshWorkloadFence(ctx, WorkloadFenceObservation{
		InventoryDigest: observed.InventoryDigest, SnapshotID: observed.SnapshotID, MeasuredAt: observed.MeasuredAt, ReadAt: observed.ReadAt,
	}, started)
}
