// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

func (j *Journal) sampleSuccessorPool(ctx context.Context, enrollment Enrollment, b installedRoutedBootstrap,
	entry *routedSuccessorEntry, progress rolloutProgress, now func() time.Time,
) error {
	i := entry.Intent
	if _, ok := b.appliedInactiveSuccessor(i, progress); !ok {
		return errRoutedState
	}
	sampler := b.slotSampler(i.TargetID)
	if sampler == nil {
		return errRoutedEnrollment
	}
	// The slot's paired samplers attest readiness for publication. An HTTPS
	// observation of this Deployment requires its pool to be accepting first.
	fence := routeledger.Fence{Generation: i.Pair.Generation, Revision: i.Pair.Revision,
		TargetsDigest: i.Pair.Digest, ControllerID: b.route.ControllerID}
	observed, err := sampler.Sample(ctx, b.scope, i.TargetID,
		rolloutsampler.Request{Fence: fence, ProtectedTargets: targets(enrollment), Replicas: i.Replicas})
	if err != nil {
		return fmt.Errorf("sample successor Deployment %s: %w", i.TargetID, errors.Join(errRoutedSample, err))
	}
	progress, err = b.readRollout(ctx, i.Pair)
	if err != nil {
		return err
	}
	slot, ok := b.appliedInactiveSuccessor(i, progress)
	if !ok || progress.EdgeVersion == math.MaxInt64 {
		return errRoutedState
	}
	selection := routedSelection{ExpectedEdge: progress.EdgeVersion, SnapshotID: observed.SnapshotID,
		ObservedAt: observed.Selection.ObservedAt.UTC().Format(routeledger.ObservationTimeLayout), InstanceIDs: slices.Clone(observed.Selection.InstanceIDs)}
	settledAt, _ := parseOwnerTime(slot.SettledAt)
	if !observed.Selection.ObservedAt.After(settledAt) || !selection.validObservation(i.Replicas) || !selection.fresh(now()) {
		return errRoutedSample
	}
	pool := routedPool{routedSelection: selection, CommandID: i.poolCommandID(selection)}
	if entry.LastExpired != nil && !entry.LastExpired.allows(pool) {
		return errRoutedSample
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	entry.Pool, entry.Phase = &pool, attemptedSuccessorPool
	if err := j.saveRoutedSuccessor(b, entry); err != nil {
		return err
	}
	return j.publishSuccessorPool(ctx, b, entry, now)
}

func (b installedRoutedBootstrap) appliedInactiveSuccessor(i routedSuccessorIntent, progress rolloutProgress) (routedSlot, bool) {
	position, err := i.inactiveSlot(progress)
	if err != nil {
		return routedSlot{}, false
	}
	slot := progress.Slots[position].routedSlot
	return slot, slot.Result == routeledger.SlotApplied && matchesSuccessorEdit(slot, b.Slots[position], i, i.edit(b.route.ControllerID))
}

func (j *Journal) reconcileSuccessorPool(ctx context.Context, b installedRoutedBootstrap,
	entry *routedSuccessorEntry, progress rolloutProgress, now func() time.Time,
) error {
	if entry.Phase == publishedSuccessorPool {
		if !b.successorPoolAccepts(entry, progress) {
			return errRoutedState
		}
		return nil
	}
	if _, ok := b.appliedInactiveSuccessor(entry.Intent, progress); ok && progress.EdgeVersion == entry.Pool.ExpectedEdge && entry.Pool.fresh(now()) {
		return j.publishSuccessorPool(ctx, b, entry, now)
	}
	// A live successor or a changed edge is insufficient to establish the
	// outcome of the original command. Resolve it at the protected owner.
	return j.resolveSuccessorPool(ctx, b, entry)
}

func (j *Journal) publishSuccessorPool(ctx context.Context, b installedRoutedBootstrap,
	entry *routedSuccessorEntry, now func() time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !entry.Pool.fresh(now()) {
		return errRoutedSample
	}
	if err := b.publish(ctx, entry.Intent.Pair, *entry.Pool); err != nil {
		return errors.Join(errRoutedPoolUnknown, err)
	}
	return j.confirmSuccessorPool(ctx, b, entry)
}

func (j *Journal) resolveSuccessorPool(ctx context.Context, b installedRoutedBootstrap, entry *routedSuccessorEntry) error {
	resolution, err := b.resolvePool(ctx, entry.Intent.Pair, *entry.Pool)
	if err != nil {
		return errors.Join(errRoutedPoolUnknown, err)
	}
	switch resolution.State {
	case routeledger.PoolApplied:
		if resolution.EdgeVersion != entry.Pool.ExpectedEdge+1 || resolution.ExpiredAt != "" {
			return errOwnerResponse
		}
		return j.confirmSuccessorPool(ctx, b, entry)
	case routeledger.PoolExpiredUnapplied:
		expired := expiredRoutedAttempt{CommandID: resolution.CommandID, ObservedAt: entry.Pool.ObservedAt, ConfirmedAt: resolution.ExpiredAt}
		if resolution.EdgeVersion != 0 || !expired.valid() {
			return errOwnerResponse
		}
		progress, err := b.readRollout(ctx, entry.Intent.Pair)
		if err != nil {
			return err
		}
		if _, ok := b.appliedInactiveSuccessor(entry.Intent, progress); !ok || progress.EdgeVersion < entry.Pool.ExpectedEdge {
			return errRoutedState
		}
		entry.Phase, entry.Pool, entry.LastExpired = settledSuccessor, nil, &expired
		return j.saveRoutedSuccessor(b, entry)
	default:
		return errOwnerResponse
	}
}

func (j *Journal) resolveHistoricalSuccessorPool(ctx context.Context, b installedRoutedBootstrap,
	entry *routedSuccessorEntry, current pair,
) error {
	prior := entry.Intent.Pair
	resolution, err := b.resolvePriorPool(ctx, current, prior, *entry.Pool)
	if err != nil {
		return errors.Join(errRoutedPoolUnknown, err)
	}
	witness := &routedPriorPoolWitness{CurrentPair: current, Resolution: resolution}
	if !witness.valid(b, prior, *entry.Pool) {
		return errors.Join(errRoutedPoolUnknown, errOwnerResponse)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// An old receipt never describes a current publication. A subsequent poll
	// must freshly confirm the serving direction before any new staging.
	entry.Phase, entry.PriorResolution = historicalSuccessorPool, witness
	return j.saveRoutedSuccessor(b, entry)
}

func (j *Journal) confirmSuccessorPool(ctx context.Context, b installedRoutedBootstrap, entry *routedSuccessorEntry) error {
	progress, err := b.readRollout(ctx, entry.Intent.Pair)
	if err != nil {
		return err
	}
	if !b.successorPoolAccepts(entry, progress) {
		return errRoutedState
	}
	entry.Phase = publishedSuccessorPool
	return j.saveRoutedSuccessor(b, entry)
}

func (b installedRoutedBootstrap) successorPoolAccepts(entry *routedSuccessorEntry, progress rolloutProgress) bool {
	position := b.slotIndex(entry.Intent.TargetID)
	if position < 0 {
		return false
	}
	slot := progress.Slots[position]
	return progress.PoolCommandID == entry.Pool.CommandID && progress.EdgeVersion >= entry.Pool.ExpectedEdge+1 &&
		*slot.Accepting && slot.Result == routeledger.SlotApplied &&
		matchesSuccessorEdit(slot.routedSlot, b.Slots[position], entry.Intent, entry.Intent.edit(b.route.ControllerID))
}
