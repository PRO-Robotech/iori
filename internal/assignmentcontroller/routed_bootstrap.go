// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errRoutedDeclaration = errors.New("routed bootstrap requires the enrolled HTTPS component and its exact route declaration")
	errRoutedState       = errors.New("routed bootstrap requires its exact virgin route and slot state")
	errRoutedSample      = errors.New("routed bootstrap requires a fresh observation of all declared Ready replicas")
	errRoutedPoolUnknown = errors.New("routed bootstrap publication requires recovery of the exact attempted observation")
)

func selectRoutedBootstrap(target *ioriv1.ControllerTarget, enrollment Enrollment) (installedRoutedBootstrap, routedIntent, error) {
	b, err := enrollment.RoutedBootstrap.installed(enrollment)
	if err != nil {
		return installedRoutedBootstrap{}, routedIntent{}, err
	}
	p, normalized, err := activeRevisionSpec(target, enrollment)
	if err != nil || normalized == nil {
		return b, routedIntent{}, err
	}
	for _, component := range normalized.Spec.GetComponents() {
		if component.GetComponentId() != b.ComponentID {
			continue
		}
		route, replicas := component.GetRoute(), component.GetReplicas()
		if component.GetKind() != "web" || route.GetId() != b.RouteID || route.GetVersion() != b.RouteVersion ||
			replicas <= 0 || replicas > routeledger.MaxPoolInstances {
			return b, routedIntent{}, errRoutedDeclaration
		}
		return b, routedIntent{Version: routedJournalVersion, Binding: b.binding, Pair: p,
			Fingerprint: normalized.ComponentFingerprints[b.ComponentID], Replicas: replicas}, nil
	}
	return b, routedIntent{}, errRoutedDeclaration
}

func (j *Journal) reconcileRoutedBootstrap(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment, now func() time.Time) error {
	if enrollment.RoutedBootstrap == nil {
		return nil
	}
	b, intent, err := selectRoutedBootstrap(target, enrollment)
	if err != nil || intent.Pair.Revision == 0 {
		return err
	}
	j.routed.Lock()
	defer j.routed.Unlock()
	entry, err := j.readRouted(b)
	if err != nil {
		return err
	}
	if entry != nil && entry.Intent != intent {
		if entry.Phase != publishedRoutedPool || !intent.Pair.advances(entry.Intent.Pair) {
			return errRecoveryRequired
		}
		// Bootstrap remains complete after the active assignment advances.
		// Protected readback is still required. A successor's rollout is
		// not a retry of the first publication.
		progress, err := b.readRollout(ctx, intent.Pair)
		if err != nil {
			return err
		}
		if !b.confirmedServingPool(progress, *entry) {
			return errRoutedState
		}
		return j.prepareRoutedSuccessor(ctx, enrollment, b, intent, progress, now)
	}
	if entry == nil && b.Successor != nil {
		// A different controller can own the new fence without the former
		// controller's local bootstrap journal. Read the inherited pool.
		inherited, err := b.readInheritedRollout(ctx, intent.Pair)
		if err != nil {
			return err
		}
		if inherited != nil {
			return j.prepareRoutedSuccessor(ctx, enrollment, b, intent, *inherited, now)
		}
	}
	if entry == nil {
		entry = &routedEntry{Intent: intent, Phase: enableRoutedSlots}
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	return j.advanceRoutedBootstrap(ctx, enrollment, b, entry, now)
}

func (j *Journal) advanceRoutedBootstrap(ctx context.Context, enrollment Enrollment, b installedRoutedBootstrap, entry *routedEntry, now func() time.Time) error {
	p := entry.Intent.Pair
	if entry.Phase == enableRoutedSlots {
		request := action("enable-rollout-checked", p)
		request.RouteID, request.RouteVersion, request.Slots = b.RouteID, b.RouteVersion, b.Slots
		if err := b.route.routeAck(ctx, request); err != nil {
			return err
		}
	}
	progress, err := b.readRollout(ctx, p)
	if err != nil {
		return err
	}
	if entry.Phase == publishedRoutedPool {
		if !b.confirmedServingPool(progress, *entry) {
			return errRoutedState
		}
		return nil
	}
	if entry.Phase == attemptedRoutedPool && b.confirmedServingPool(progress, *entry) {
		// A live pool can outlast the publisher's response. Independently
		// resolve the original command, even if a later publication serves.
		return j.resolveRoutedPool(ctx, b, entry, false)
	}
	if !b.emptyPool(progress) {
		return errRoutedState
	}
	slot := progress.Slots[b.chosen].routedSlot
	if entry.Phase == enableRoutedSlots {
		if !slot.virgin() {
			return errRoutedState
		}
		entry.ChangeDigest, err = b.workload.previewWorkload(ctx, p, b.ComponentID)
		if err != nil {
			return err
		}
		entry.Phase = reserveRoutedSlot
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	edit := b.edit(*entry)
	if entry.Phase == reserveRoutedSlot {
		if slot.virgin() {
			var previousEpoch int64
			request := b.slotAction("reserve-slot", edit)
			request.PreviousEpoch = &previousEpoch
			slot, err = ownerCall[routedSlot](ctx, b.route, request, "slot")
			if err != nil {
				return err
			}
		}
		if !slot.matches(b.Slots[b.chosen], edit) || slot.Result != "" {
			return errRoutedState
		}
		entry.Phase = executeRoutedWorkload
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	if !slot.matches(b.Slots[b.chosen], edit) {
		return errRoutedState
	}
	if entry.Phase == executeRoutedWorkload {
		if slot.Result != "" {
			return errRoutedState
		}
		if err := b.execute(ctx, edit); err != nil {
			return err
		}
		entry.Phase = settleRoutedSlot
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	if entry.Phase == settleRoutedSlot {
		if slot.Result != "" && slot.Result != routeledger.SlotApplied {
			return errRoutedState
		}
		if err := b.settle(ctx, edit, slot.Result == ""); err != nil {
			return err
		}
		progress, err = b.readRollout(ctx, p)
		if err != nil {
			return err
		}
		if !b.emptyPool(progress) {
			return errRoutedState
		}
		slot = progress.Slots[b.chosen].routedSlot
		entry.Phase = sampleRoutedSlot
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	if !slot.matches(b.Slots[b.chosen], edit) || slot.Result != routeledger.SlotApplied {
		return errRoutedState
	}
	if entry.Phase == attemptedRoutedPool && entry.Pool.expired(now()) {
		return j.resolveRoutedPool(ctx, b, entry, true)
	}
	if entry.Phase == sampleRoutedSlot || (entry.Phase == readyRoutedPool && !entry.Pool.fresh(now())) {
		pool, err := b.sample(ctx, enrollment, *entry, edit, now)
		if err != nil {
			return err
		}
		if entry.LastExpired != nil && !entry.LastExpired.allows(pool) {
			return errRoutedSample
		}
		entry.Pool, entry.Phase = &pool, readyRoutedPool
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	if entry.Phase == readyRoutedPool {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.Pool.fresh(now()) {
			return errRoutedSample
		}
		entry.Phase = attemptedRoutedPool
		if err := j.saveRouted(b, entry); err != nil {
			return err
		}
	}
	return j.publishRoutedPool(ctx, b, entry)
}

func (j *Journal) publishRoutedPool(ctx context.Context, b installedRoutedBootstrap, entry *routedEntry) error {
	p := entry.Intent.Pair
	if err := b.publish(ctx, p, *entry.Pool); err != nil {
		return errors.Join(errRoutedPoolUnknown, err)
	}
	return j.confirmRoutedPublication(ctx, b, entry)
}

func (j *Journal) confirmRoutedPublication(ctx context.Context, b installedRoutedBootstrap, entry *routedEntry) error {
	progress, err := b.readRollout(ctx, entry.Intent.Pair)
	if err != nil {
		return err
	}
	if !b.confirmedServingPool(progress, *entry) {
		return errRoutedState
	}
	entry.Phase = publishedRoutedPool
	return j.saveRouted(b, entry)
}

func (b installedRoutedBootstrap) emptyPool(progress rolloutProgress) bool {
	selected, other := progress.Slots[b.chosen], progress.Slots[1-b.chosen]
	return progress.EdgeVersion == initialEdgeVersion && progress.PoolCommandID == "" &&
		!*selected.Accepting && selected.InFlight == 0 && other.virgin() && !*other.Accepting && other.InFlight == 0
}

// confirmedServingPool checks current owner state against the first
// publication. A later command is a distinct pool, not a receipt for this one.
func (b installedRoutedBootstrap) confirmedServingPool(progress rolloutProgress, entry routedEntry) bool {
	if entry.Pool == nil || progress.PoolCommandID == "" {
		return false
	}
	publicationEdge := entry.Pool.ExpectedEdge + 1
	if progress.PoolCommandID != entry.Pool.CommandID {
		return progress.EdgeVersion > publicationEdge
	}
	selected := progress.Slots[b.chosen]
	return progress.EdgeVersion >= publicationEdge && *selected.Accepting &&
		selected.Result == routeledger.SlotApplied && selected.matches(b.Slots[b.chosen], b.edit(entry))
}

func (b installedRoutedBootstrap) edit(e routedEntry) routedSlotEdit {
	return routedSlotEdit{Pair: e.Intent.Pair, ControllerID: b.route.ControllerID, CommandID: e.workloadCommandID(), ChangeDigest: e.ChangeDigest}
}

func (b installedRoutedBootstrap) slotAction(name string, edit routedSlotEdit) ownerRequest {
	request := action(name, edit.Pair)
	request.TargetID, request.CommandID, request.ChangeDigest = b.BootstrapTargetID, edit.CommandID, edit.ChangeDigest
	return request
}

func (b installedRoutedBootstrap) execute(ctx context.Context, edit routedSlotEdit) error {
	// An existing reservation can only be confirmed by the workload owner.
	// Exact absence lets the owner's command journal deduplicate a replay.
	receipt, err := b.workload.recoverWorkload(ctx, edit.Pair, b.ComponentID, edit.CommandID, edit.ChangeDigest)
	if err != nil {
		return err
	}
	if receipt != nil {
		return receipt.confirmed(edit.CommandID, edit.ChangeDigest)
	}
	actual, err := b.workload.executeWorkload(ctx, edit.Pair, b.ComponentID, edit.CommandID, edit.ChangeDigest)
	if err != nil {
		return err
	}
	return actual.confirmed(edit.CommandID, edit.ChangeDigest)
}

func (b installedRoutedBootstrap) settle(ctx context.Context, edit routedSlotEdit, pending bool) error {
	if pending {
		request := b.slotAction("settle-slot", edit)
		request.Epoch = 1
		if err := b.route.routeAck(ctx, request); err != nil {
			return err
		}
	}
	request := action("read-slot", edit.Pair)
	request.TargetID = b.BootstrapTargetID
	slot, err := ownerCall[routedSlot](ctx, b.route, request, "slot")
	if err != nil {
		return err
	}
	if !slot.matches(b.Slots[b.chosen], edit) || slot.Result != routeledger.SlotApplied {
		return errRoutedState
	}
	return nil
}

func (b installedRoutedBootstrap) sample(ctx context.Context, enrollment Enrollment, entry routedEntry, edit routedSlotEdit, now func() time.Time) (routedPool, error) {
	fence := routeledger.Fence{Generation: edit.Pair.Generation, Revision: edit.Pair.Revision,
		TargetsDigest: edit.Pair.Digest, ControllerID: edit.ControllerID}
	observed, err := b.Sampler.Sample(ctx, b.scope, b.BootstrapTargetID,
		rolloutsampler.Request{Fence: fence, ProtectedTargets: targets(enrollment), Replicas: entry.Intent.Replicas})
	if err != nil {
		return routedPool{}, fmt.Errorf("sample routed Deployment %s: %w", b.BootstrapTargetID, err)
	}
	selection := routedSelection{ExpectedEdge: initialEdgeVersion, SnapshotID: observed.SnapshotID,
		ObservedAt: observed.Selection.ObservedAt.UTC().Format(routeledger.ObservationTimeLayout), InstanceIDs: slices.Clone(observed.Selection.InstanceIDs)}
	if !selection.valid(entry.Intent.Replicas) || !selection.fresh(now()) {
		return routedPool{}, errRoutedSample
	}
	return routedPool{routedSelection: selection, CommandID: entry.poolCommandID(selection)}, nil
}

func (b installedRoutedBootstrap) publish(ctx context.Context, p pair, pool routedPool) error {
	request := action("publish-pool", p)
	request.CommandID, request.ExpectedEdge = pool.CommandID, pool.ExpectedEdge
	request.ObservedAt, request.InstanceIDs = pool.ObservedAt, pool.InstanceIDs
	// The reply carries only the successor edge version. The pool command and
	// its applied slot are confirmed by a subsequent authoritative read.
	fields, err := b.route.call(ctx, request)
	if err != nil {
		return err
	}
	if len(fields) != 3 || string(fields["edgeVersion"]) != strconv.Quote(strconv.FormatInt(pool.ExpectedEdge+1, 10)) {
		return errOwnerResponse
	}
	return nil
}

// This is the only routed operation available before the full open vector
// can be read again. Both owners check the live pending reservation and the
// workload owner confirms its native outcome without dispatching a patch.
func (j *Journal) recoverRoutedBootstrap(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) (bool, error) {
	if enrollment.RoutedBootstrap == nil {
		return false, nil
	}
	b, intent, err := selectRoutedBootstrap(target, enrollment)
	if err != nil || intent.Pair.Revision == 0 {
		return false, err
	}
	j.routed.Lock()
	defer j.routed.Unlock()
	entry, err := j.readRouted(b)
	if err != nil {
		return false, err
	}
	if entry == nil || entry.Phase == publishedRoutedPool {
		return j.recoverRoutedSuccessor(ctx, b, intent)
	}
	if entry.Intent != intent {
		return false, errRecoveryRequired
	}
	if entry.Phase != executeRoutedWorkload {
		return false, nil
	}
	progress, err := b.readRollout(ctx, intent.Pair)
	if err != nil {
		return false, err
	}
	slot, edit := progress.Slots[b.chosen], b.edit(*entry)
	if !b.emptyPool(progress) || !slot.matches(b.Slots[b.chosen], edit) || slot.Result != "" {
		return false, errRoutedState
	}
	receipt, err := b.workload.recoverWorkload(ctx, edit.Pair, b.ComponentID, edit.CommandID, edit.ChangeDigest)
	if err != nil || receipt == nil {
		return false, err
	}
	if err := receipt.confirmed(edit.CommandID, edit.ChangeDigest); err != nil {
		return false, err
	}
	entry.Phase = settleRoutedSlot
	if err := j.saveRouted(b, entry); err != nil {
		return false, err
	}
	return true, nil
}
