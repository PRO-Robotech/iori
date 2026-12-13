// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type routedPoolResolution struct {
	State        routeledger.PoolResolutionState `json:"state"`
	CommandID    string                          `json:"commandId"`
	IntentDigest string                          `json:"intentDigest"`
	EdgeVersion  int64                           `json:"edgeVersion,string,omitempty"`
	ExpiredAt    string                          `json:"expiredUnappliedAt,omitempty"`
}

func (b installedRoutedBootstrap) resolvePool(ctx context.Context, p pair, pool routedPool) (routedPoolResolution, error) {
	at, ok := parseOwnerTime(pool.ObservedAt)
	if !ok {
		return routedPoolResolution{}, errRecoveryRequired
	}
	fence := routeledger.Fence{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest, ControllerID: b.route.ControllerID}
	command := routeledger.VerifiedPoolCommand{CommandID: pool.CommandID, ExpectedEdgeVersion: pool.ExpectedEdge,
		Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: pool.InstanceIDs}}
	intent, err := routeledger.VerifiedPoolIntentDigest(b.scope, fence, command)
	if err != nil {
		return routedPoolResolution{}, err
	}
	request := action("resolve-publish-pool", p)
	request.CommandID, request.ExpectedEdge = pool.CommandID, pool.ExpectedEdge
	request.ObservedAt, request.InstanceIDs, request.IntentDigest = pool.ObservedAt, pool.InstanceIDs, intent
	resolution, err := ownerCall[routedPoolResolution](ctx, b.route, request, "resolution")
	if err == nil && (resolution.CommandID != pool.CommandID || resolution.IntentDigest != intent) {
		return routedPoolResolution{}, errOwnerResponse
	}
	return resolution, err
}

func (j *Journal) resolveRoutedPool(ctx context.Context, b installedRoutedBootstrap, entry *routedEntry, mayResample bool) error {
	resolution, err := b.resolvePool(ctx, entry.Intent.Pair, *entry.Pool)
	if err != nil {
		return errors.Join(errRoutedPoolUnknown, err)
	}
	switch resolution.State {
	case routeledger.PoolApplied:
		if resolution.EdgeVersion != entry.Pool.ExpectedEdge+1 || resolution.ExpiredAt != "" {
			return errOwnerResponse
		}
		return j.confirmRoutedPublication(ctx, b, entry)
	case routeledger.PoolExpiredUnapplied:
		if !mayResample || resolution.EdgeVersion != 0 {
			return errRoutedState
		}
		expired := expiredRoutedAttempt{CommandID: resolution.CommandID, ObservedAt: entry.Pool.ObservedAt, ConfirmedAt: resolution.ExpiredAt}
		if !expired.valid() {
			return errOwnerResponse
		}
		progress, err := b.readRollout(ctx, entry.Intent.Pair)
		if err != nil {
			return err
		}
		slot := progress.Slots[b.chosen]
		if !b.emptyPool(progress) || slot.Result != routeledger.SlotApplied || !slot.matches(b.Slots[b.chosen], b.edit(*entry)) {
			return errRoutedState
		}
		// Persist the terminal receipt before the next poll can sample. A
		// restart after a lost write ack can only resume exact resolution.
		entry.Phase, entry.Pool, entry.LastExpired = sampleRoutedSlot, nil, &expired
		return j.saveRouted(b, entry)
	default:
		return errOwnerResponse
	}
}
