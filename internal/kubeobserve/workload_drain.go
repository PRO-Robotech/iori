// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"maps"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// WorkloadRetirementBackend keeps collection access on an independent read
// credential. Slot admission must keep the Deployment selector exclusive and
// preserve those labels on its ReplicaSets and Pods.
type WorkloadRetirementBackend struct {
	*WorkloadFence
	inventory *Reader
}

var _ workloadfence.RetirementReader = (*WorkloadRetirementBackend)(nil)

func NewWorkloadRetirementBackend(writer *WorkloadFence, inventory *Reader) (*WorkloadRetirementBackend, error) {
	if writer == nil || writer.slot == nil || inventory == nil ||
		inventory.namespace != writer.object.Namespace ||
		inventory.endpoint.Scheme != writer.scope.origin.Scheme || inventory.endpoint.Host != writer.scope.origin.Host ||
		!maps.Equal(inventory.matchLabels, writer.slot.SelectorLabels) {
		return nil, ErrInvalidConfig
	}
	return &WorkloadRetirementBackend{WorkloadFence: writer, inventory: inventory}, nil
}

// ReadDrain brackets a complete, Most Recent Pod list with stable owner
// replica sets and an exact, reconciled Deployment. The conclusion concerns
// persisted Kubernetes objects on this slot.
func (r *WorkloadRetirementBackend) ReadDrain(ctx context.Context, expected workloadfence.ObjectState) (workloadfence.ObjectState, error) {
	before, err := r.ReadRetirement(ctx, expected)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	first, err := r.inventory.ownedReplicaSetsAtZero(ctx, UID(before.Object.UID))
	if err != nil {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	pods, err := r.inventory.List(ctx)
	if err != nil || len(pods.Pods) != 0 {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	last, err := r.inventory.ownedReplicaSetsAtZero(ctx, UID(before.Object.UID))
	if err != nil || last != first {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	after, err := r.ReadRetirement(ctx, expected)
	if err != nil || after != before || ctx.Err() != nil {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	return after, nil
}
