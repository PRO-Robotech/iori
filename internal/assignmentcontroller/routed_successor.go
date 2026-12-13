// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/routeledger"
)

func (b installedRoutedBootstrap) readInheritedRollout(ctx context.Context, current pair) (*rolloutProgress, error) {
	g, err := ownerCall[gate](ctx, b.route, action("read-open", current), "gate")
	if err != nil {
		return nil, err
	}
	if g.Pair != current || g.Open == nil || !*g.Open || g.EdgeVersion < initialEdgeVersion || g.RemovedAtRevision != 0 {
		return nil, errRoutedState
	}
	if g.EdgeVersion == initialEdgeVersion {
		return nil, nil
	}
	progress, err := b.readRollout(ctx, current)
	if err != nil {
		return nil, err
	}
	if progress.EdgeVersion < g.EdgeVersion || progress.PoolCommandID == "" {
		return nil, errRoutedState
	}
	return &progress, nil
}

// prepareRoutedSuccessor advances the configured successor while the bootstrap
// slot serves. The owner retains that pool through reservation, Kubernetes CAS
// and settlement.
func (j *Journal) prepareRoutedSuccessor(ctx context.Context, enrollment Enrollment, b installedRoutedBootstrap,
	desired routedIntent, progress rolloutProgress, now func() time.Time,
) error {
	if b.Successor == nil {
		return nil
	}
	desired.Binding = b.successorBinding
	saved, err := j.loadRoutedSuccessor(b)
	if err != nil {
		return err
	}
	if saved != nil {
		if saved.Intent.Pair == desired.Pair {
			if saved.Intent.routedIntent != desired || saved.Phase == historicalSuccessorPool {
				return errRecoveryRequired
			}
			if saved.Phase == attemptedSuccessorPool || saved.Phase == publishedSuccessorPool {
				return j.reconcileSuccessorPool(ctx, b, saved, progress, now)
			}
		} else if !desired.Pair.advances(saved.Intent.Pair) {
			return errRecoveryRequired
		} else if saved.Phase == attemptedSuccessorPool {
			return j.resolveHistoricalSuccessorPool(ctx, b, saved, desired.Pair)
		} else if saved.Phase == historicalSuccessorPool && desired.Pair != saved.PriorResolution.CurrentPair &&
			!desired.Pair.advances(saved.PriorResolution.CurrentPair) {
			return errRecoveryRequired
		}
	}
	next := 1 - b.chosen
	serving, candidate := progress.Slots[b.chosen], progress.Slots[next]
	if serving.TargetID != b.BootstrapTargetID || candidate.TargetID != b.Successor.TargetID ||
		!*serving.Accepting || *candidate.Accepting || progress.PoolCommandID == "" || serving.Edit == nil {
		return errRoutedState
	}
	if saved != nil && saved.Intent.Pair == desired.Pair {
		if saved.Phase == settledSuccessor && saved.Result == routeledger.SlotApplied {
			return j.sampleSuccessorPool(ctx, enrollment, b, saved, progress, now)
		}
		return j.advanceRoutedSuccessor(ctx, b, saved, progress)
	}
	if serving.Edit.Pair == desired.Pair {
		return nil
	}
	if !desired.Pair.advances(serving.Edit.Pair) {
		return errRoutedState
	}
	// Traffic admitted by the older pool still belongs to its Deployment.
	if candidate.InFlight != 0 {
		return nil
	}
	if candidate.Edit != nil {
		if !desired.Pair.advances(candidate.Edit.Pair) {
			// A current untracked reservation or command cannot be adopted.
			return errRecoveryRequired
		}
		if candidate.Result == "" {
			// The current fence can settle the exact predecessor edit. The
			// workload owner must prove its outcome or durable exclusion.
			return b.settleSuccessorSlot(ctx, desired.Pair, candidate.routedSlot)
		}
	}

	change, err := b.workloads[next].previewWorkload(ctx, desired.Pair, b.ComponentID)
	if err != nil {
		return err
	}
	entry := &routedSuccessorEntry{Phase: reserveSuccessor, Intent: routedSuccessorIntent{
		routedIntent: desired,
		Serving: routedServingPool{TargetID: serving.TargetID, CommandID: progress.PoolCommandID,
			Edge: progress.EdgeVersion, Epoch: serving.Epoch, Edit: *serving.Edit},
		TargetID: candidate.TargetID, PreviousEpoch: candidate.Epoch, ChangeDigest: change,
	}}
	if err := j.saveRoutedSuccessor(b, entry); err != nil {
		return err
	}
	return j.advanceRoutedSuccessor(ctx, b, entry, progress)
}

func (j *Journal) advanceRoutedSuccessor(ctx context.Context, b installedRoutedBootstrap, entry *routedSuccessorEntry, progress rolloutProgress) error {
	i := entry.Intent
	position, err := i.inactiveSlot(progress)
	if err != nil {
		return err
	}
	edit := i.edit(b.route.ControllerID)
	slot := progress.Slots[position].routedSlot
	if entry.Phase == reserveSuccessor {
		switch {
		case slot.Epoch == i.PreviousEpoch && (slot.virgin() || slot.Result.Valid()):
			request := action("reserve-slot", i.Pair)
			request.TargetID, request.CommandID, request.ChangeDigest = i.TargetID, edit.CommandID, edit.ChangeDigest
			request.PreviousEpoch = &i.PreviousEpoch
			reserved, err := ownerCall[routedSlot](ctx, b.route, request, "slot")
			if err != nil {
				return err
			}
			if !matchesSuccessorEdit(reserved, b.Slots[position], i, edit) || reserved.Result != "" {
				return errOwnerResponse
			}
		case matchesSuccessorEdit(slot, b.Slots[position], i, edit) && slot.Result == "":
			// The exact reservation survived a lost response.
		default:
			return errRoutedState
		}
		entry.Phase = executeSuccessor
		if err := j.saveRoutedSuccessor(b, entry); err != nil {
			return err
		}
		slot, err = b.readSuccessorSlot(ctx, i, position, edit)
		if err != nil {
			return err
		}
	}
	if !matchesSuccessorEdit(slot, b.Slots[position], i, edit) {
		return errRoutedState
	}
	if entry.Phase == executeSuccessor {
		if slot.Result != "" {
			return errRoutedState
		}
		owner := b.workloads[position]
		receipt, err := owner.recoverWorkload(ctx, i.Pair, b.ComponentID, edit.CommandID, edit.ChangeDigest)
		if err != nil {
			return err
		}
		if receipt == nil {
			pending, err := b.readSuccessorSlot(ctx, i, position, edit)
			if err != nil {
				return err
			}
			if pending.Result != "" {
				return errRoutedState
			}
			applied, err := owner.executeWorkload(ctx, i.Pair, b.ComponentID, edit.CommandID, edit.ChangeDigest)
			if err != nil {
				return err
			}
			receipt = &applied
		}
		if err := j.recordSuccessorEffect(b, entry, edit, *receipt); err != nil {
			return err
		}
		slot, err = b.readSuccessorSlot(ctx, i, position, edit)
		if err != nil {
			return err
		}
	}
	if entry.Phase == settleSuccessor {
		if slot.Result == "" {
			if err := b.settleSuccessorSlot(ctx, i.Pair, slot); err != nil {
				return err
			}
			slot, err = b.readSuccessorSlot(ctx, i, position, edit)
			if err != nil {
				return err
			}
		}
		if slot.Result != entry.Result {
			return errRoutedState
		}
		entry.Phase = settledSuccessor
		if err := j.saveRoutedSuccessor(b, entry); err != nil {
			return err
		}
	}
	if entry.Result != slot.Result {
		return errRoutedState
	}
	if entry.Result == routeledger.SlotStopped {
		return errWorkloadStopped
	}
	return nil
}

func (i routedSuccessorIntent) inactiveSlot(progress rolloutProgress) (int, error) {
	serving := slices.IndexFunc(progress.Slots, func(slot rolloutSlot) bool { return slot.TargetID == i.Serving.TargetID })
	if serving < 0 || progress.PoolCommandID != i.Serving.CommandID || progress.EdgeVersion < i.Serving.Edge {
		return -1, errRoutedState
	}
	old, candidate := progress.Slots[serving], progress.Slots[1-serving]
	if !*old.Accepting || old.Epoch != i.Serving.Epoch || old.Edit == nil || *old.Edit != i.Serving.Edit ||
		candidate.TargetID != i.TargetID || *candidate.Accepting || candidate.InFlight != 0 {
		return -1, errRoutedState
	}
	return 1 - serving, nil
}

func matchesSuccessorEdit(slot routedSlot, physical RoutedBootstrapSlot, intent routedSuccessorIntent, edit routedSlotEdit) bool {
	return slot.RoutedBootstrapSlot == physical && slot.Epoch == intent.PreviousEpoch+1 && slot.Edit != nil && *slot.Edit == edit
}

func (b installedRoutedBootstrap) readSuccessorSlot(ctx context.Context, i routedSuccessorIntent, position int, edit routedSlotEdit) (routedSlot, error) {
	progress, err := b.readRollout(ctx, i.Pair)
	if err != nil {
		return routedSlot{}, err
	}
	actual, err := i.inactiveSlot(progress)
	if err != nil {
		return routedSlot{}, err
	}
	slot := progress.Slots[actual].routedSlot
	if actual != position || !matchesSuccessorEdit(slot, b.Slots[position], i, edit) {
		return routedSlot{}, errRoutedState
	}
	return slot, nil
}

func (b installedRoutedBootstrap) settleSuccessorSlot(ctx context.Context, current pair, slot routedSlot) error {
	request := action("settle-slot", current)
	request.TargetID, request.Epoch = slot.TargetID, slot.Epoch
	request.CommandID, request.ChangeDigest = slot.Edit.CommandID, slot.Edit.ChangeDigest
	return b.route.routeAck(ctx, request)
}

func (j *Journal) recordSuccessorEffect(b installedRoutedBootstrap, entry *routedSuccessorEntry, edit routedSlotEdit, receipt workloadReceipt) error {
	switch err := receipt.confirmed(edit.CommandID, edit.ChangeDigest); {
	case err == nil:
		entry.Result = routeledger.SlotApplied
	case errors.Is(err, errWorkloadStopped):
		entry.Result = routeledger.SlotStopped
	default:
		return err
	}
	entry.Phase = settleSuccessor
	return j.saveRoutedSuccessor(b, entry)
}

// Before the full gate readback, only read-only recovery of the already
// reserved exact command is permitted. Execution and settlement wait for it.
func (j *Journal) recoverRoutedSuccessor(ctx context.Context, b installedRoutedBootstrap, desired routedIntent) (bool, error) {
	if b.Successor == nil {
		return false, nil
	}
	entry, err := j.loadRoutedSuccessor(b)
	if err != nil || entry == nil || entry.Phase != executeSuccessor {
		return false, err
	}
	desired.Binding = b.successorBinding
	i := entry.Intent
	if i.routedIntent != desired {
		return false, errRecoveryRequired
	}
	position := slices.IndexFunc(b.Slots, func(slot RoutedBootstrapSlot) bool { return slot.TargetID == i.TargetID })
	edit := i.edit(b.route.ControllerID)
	slot, err := b.readSuccessorSlot(ctx, i, position, edit)
	if err != nil {
		return false, err
	}
	if slot.Result != "" {
		return false, errRoutedState
	}
	receipt, err := b.workloads[position].recoverWorkload(ctx, i.Pair, b.ComponentID, edit.CommandID, edit.ChangeDigest)
	if err != nil || receipt == nil {
		return false, err
	}
	if err := j.recordSuccessorEffect(b, entry, edit, *receipt); err != nil {
		return false, err
	}
	return true, nil
}
