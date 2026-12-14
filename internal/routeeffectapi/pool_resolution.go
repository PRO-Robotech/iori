// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type poolPublicationResolver interface {
	ResolvePoolPublication(context.Context, routeledger.Fence, routeledger.VerifiedPoolCommand, string) (routeledger.PoolResolution, error)
}

type priorPoolPublicationResolver interface {
	ResolvePriorPoolPublication(context.Context, routeledger.Fence, routeledger.Fence, routeledger.VerifiedPoolCommand, string) (routeledger.PoolResolution, error)
}

var _ poolPublicationResolver = (*routeledger.FenceOwner)(nil)
var _ priorPoolPublicationResolver = (*routeledger.FenceOwner)(nil)

type poolResolutionWire struct {
	State        routeledger.PoolResolutionState `json:"state"`
	CommandID    string                          `json:"commandId"`
	IntentDigest string                          `json:"intentDigest"`
	EdgeVersion  decimal                         `json:"edgeVersion,omitempty"`
	ExpiredAt    string                          `json:"expiredUnappliedAt,omitempty"`
}

func (h *handler) resolvePoolPublication(ctx context.Context, fence routeledger.Fence, r request) (*poolResolutionWire, error) {
	intentFence := fence
	historical := r.action == resolvePriorPublishPool
	if historical {
		intentFence = r.priorFence.Pair.fence(r.priorFence.ControllerID)
	}
	command := routeledger.VerifiedPoolCommand{Selection: routeledger.PoolSelection{InstanceIDs: r.instanceIDs, ObservedAt: r.observedAt},
		ExpectedEdgeVersion: int64(r.expectedEdgeVersion), CommandID: r.commandID}
	intent, err := routeledger.VerifiedPoolIntentDigest(h.config.Scope, intentFence, command)
	if err != nil || intent != r.intentDigest {
		return nil, routeledger.ErrConflict
	}
	var resolution routeledger.PoolResolution
	if historical {
		owner, ok := h.rollout.(priorPoolPublicationResolver)
		if !ok {
			return nil, routeledger.ErrInvalid
		}
		resolution, err = owner.ResolvePriorPoolPublication(ctx, fence, intentFence, command, intent)
	} else {
		owner, ok := h.rollout.(poolPublicationResolver)
		if !ok {
			return nil, routeledger.ErrInvalid
		}
		resolution, err = owner.ResolvePoolPublication(ctx, fence, command, intent)
	}
	if err != nil {
		return nil, err
	}
	if resolution.CommandID != r.commandID || resolution.IntentDigest != intent {
		return nil, routeledger.ErrUnavailable
	}
	reply := &poolResolutionWire{State: resolution.State, CommandID: resolution.CommandID, IntentDigest: intent}
	switch resolution.State {
	case routeledger.PoolApplied:
		if resolution.EdgeVersion != command.ExpectedEdgeVersion+1 || !resolution.ExpiredAt.IsZero() {
			return nil, routeledger.ErrUnavailable
		}
		reply.EdgeVersion = decimal(resolution.EdgeVersion)
	case routeledger.PoolExpiredUnapplied:
		if resolution.EdgeVersion != 0 || resolution.ExpiredAt.Before(r.observedAt.Add(routeledger.PoolObservationLifetime)) ||
			resolution.ExpiredAt.Year() > 9999 {
			return nil, routeledger.ErrUnavailable
		}
		reply.ExpiredAt = resolution.ExpiredAt.UTC().Format(timeLayout)
	case routeledger.PoolFencedUnapplied:
		if !historical || resolution.EdgeVersion != 0 || !resolution.ExpiredAt.IsZero() {
			return nil, routeledger.ErrUnavailable
		}
	default:
		return nil, routeledger.ErrUnavailable
	}
	return reply, nil
}
