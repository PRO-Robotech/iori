// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"bytes"
	"context"
	"time"
)

type closingUpdateAuthorityKey struct{}

// The old fence determines the exact seal, but the currently authorized
// assignment can finish a superseded close. Keep that writer with this
// attempt without changing the journaled patch or trusting admission input.
type closingUpdateAuthority struct {
	owner      *Owner
	pair       Pair
	controller string
}

func (o *Owner) closingDispatchContext(ctx context.Context, pair Pair, controller string) context.Context {
	return context.WithValue(ctx, closingUpdateAuthorityKey{}, closingUpdateAuthority{owner: o, pair: pair, controller: controller})
}

// VerifyPreparedUpdate checks an ordinary Deployment UPDATE against the current
// WAL-confirmed head. Match must compare the full native UPDATE to the offered
// patch. Dispatch is the local context of the corresponding PATCH attempt.
// The call neither sends the patch nor settles or reserves an effect.
func (o *Owner) VerifyPreparedUpdate(ctx, dispatch context.Context, before ObjectState, match func(Patch) error) error {
	if o == nil || ctx == nil || dispatch == nil || match == nil || o.routed != nil || !o.validObjectState(before) {
		return ErrInvalid
	}
	if err := dispatch.Err(); err != nil {
		return err
	}
	first, err := o.read(ctx, "")
	if err != nil {
		return err
	}
	patch, request, err := preparedOrdinaryUpdate(first, before)
	if err != nil {
		return err
	}
	closing, hasClosing := dispatch.Value(closingUpdateAuthorityKey{}).(closingUpdateAuthority)
	if first.Fence.State == Closing {
		if !hasClosing || closing.owner != o || !closing.pair.valid() || !identityPattern.MatchString(closing.controller) ||
			!first.Fence.permitsClose(closing.pair, closing.controller) {
			return ErrDenied
		}
	} else if hasClosing {
		return ErrDenied
	}
	// A caller can inspect the authorized value without sharing the journal's
	// mutable template slice or WorkloadChange pointer.
	if patch.Workload != nil {
		work := *patch.Workload
		work.Template = bytes.Clone(work.Template)
		patch.Workload = &work
	}
	if err := match(patch); err != nil {
		return err
	}
	deadline, err := o.authorizePreparedUpdate(ctx, *first.Fence, request, closing)
	if err != nil {
		return err
	}
	last, err := o.read(ctx, "")
	if err != nil {
		return err
	}
	if !samePreparedUpdateHead(first, last) || (!deadline.IsZero() && (!last.ReadAt.Before(deadline) || !time.Now().Before(deadline))) {
		return ErrStale
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return dispatch.Err()
}

func preparedOrdinaryUpdate(snapshot Snapshot, before ObjectState) (Patch, WorkRequest, error) {
	fence := snapshot.Fence
	if fence == nil || fence.RouteScope != nil || !fence.Pair.valid() || fence.Pair.Revision <= 0 ||
		fence.Epoch <= 0 || !identityPattern.MatchString(fence.ControllerIdentity) {
		return Patch{}, WorkRequest{}, ErrStale
	}
	switch fence.State {
	case Closing, Opening:
		if fence.Seal == nil {
			return Patch{}, WorkRequest{}, ErrStale
		}
		patch := fence.Seal.Patch
		if patch.Before != before || patch.Gate != gateMarker(*fence) || patch.Gate == before.Gate ||
			patch.Command != before.Command || patch.Workload != nil || patch.BeforeTemplateDigest != "" ||
			!fence.knowsCommand(before.Command) ||
			(before.Gate != fence.Gate && (fence.State != Closing || before.Gate != fence.PriorOpen)) ||
			(fence.State == Opening && (fence.Pending != nil || !snapshot.ReadAt.Before(fence.BarrierExpiresAt))) {
			return Patch{}, WorkRequest{}, ErrStale
		}
		return patch, WorkRequest{}, nil
	case Open:
		return preparedOrdinaryCommand(snapshot, before)
	default:
		return Patch{}, WorkRequest{}, ErrStale
	}
}

func preparedOrdinaryCommand(snapshot Snapshot, before ObjectState) (Patch, WorkRequest, error) {
	fence := snapshot.Fence
	command := fence.Pending
	if fence.Seal != nil || !fence.hasBarrier() || !fence.hasAdmission() || snapshot.ReadAt.Before(fence.InstalledAt) ||
		command == nil || command.State != Reserved || command.Outcome != nil || command.Rollout != nil ||
		command.Pair != fence.Pair || command.ControllerIdentity != fence.ControllerIdentity {
		return Patch{}, WorkRequest{}, ErrStale
	}
	patch := command.Patch
	if patch.Before != before || patch.Gate != before.Gate || patch.Gate != fence.Gate || before.Command != fence.LastCommand ||
		patch.Command == before.Command || patch.BeforeTemplateDigest != "" ||
		patch.Workload == nil || patch.Workload.Retire || patch.Workload.Deactivate {
		return Patch{}, WorkRequest{}, ErrStale
	}
	request := WorkRequest{ID: command.ID, ControllerIdentity: command.ControllerIdentity, ComponentID: command.ComponentID,
		Pair: command.Pair, ChangeDigest: command.ChangeDigest}
	_, changeDigest, changeErr := NormalizeChange(*patch.Workload)
	intentDigest, intentErr := commandIntentDigest(patch, nil, command.TrustedImage)
	if !request.valid() || patch.Command != commandMarker(fence.Key, request, nil) || changeErr != nil || intentErr != nil ||
		changeDigest != command.ChangeDigest || intentDigest != command.IntentDigest {
		return Patch{}, WorkRequest{}, ErrUnavailable
	}
	if err := checkTrustedReservation(snapshot.ReadAt, *fence, *command); err != nil {
		return Patch{}, WorkRequest{}, err
	}
	return patch, request, nil
}

func (o *Owner) authorizePreparedUpdate(ctx context.Context, fence Fence, request WorkRequest, closing closingUpdateAuthority) (time.Time, error) {
	switch fence.State {
	case Closing:
		return time.Time{}, o.authority.AuthorizeGate(ctx, PrepareGate, fence.Key, closing.pair, closing.controller)
	case Opening:
		return fence.BarrierExpiresAt, o.authorizeOpening(ctx, fence)
	case Open:
		recorded := fence.Pending.TrustedImage
		fresh, err := o.authorizeDispatch(ctx, fence, request, *fence.Pending)
		if err != nil {
			return time.Time{}, err
		}
		if !sameTrustedImageBinding(recorded, fresh) {
			return time.Time{}, ErrStale
		}
		if recorded != nil {
			deadline := recorded.ExpiresAt
			if fresh.ExpiresAt.Before(deadline) {
				deadline = fresh.ExpiresAt
			}
			return deadline, nil
		}
		return time.Time{}, nil
	default:
		return time.Time{}, ErrStale
	}
}

func samePreparedUpdateHead(first, last Snapshot) bool {
	if last.Fence == nil || last.ReadAt.Before(first.ReadAt) {
		return false
	}
	a, b := first.Fence, last.Fence
	if a.Sequence != b.Sequence || a.State != b.State || a.Pair != b.Pair || a.Epoch != b.Epoch ||
		a.Gate != b.Gate || a.PriorOpen != b.PriorOpen || a.LastCommand != b.LastCommand || a.ControllerIdentity != b.ControllerIdentity ||
		a.BarrierDigest != b.BarrierDigest || !a.BarrierExpiresAt.Equal(b.BarrierExpiresAt) || !a.InstalledAt.Equal(b.InstalledAt) ||
		!sameAdmission(*a, *b) || !sameJournalCommand(a.Pending, b.Pending) {
		return false
	}
	if a.Seal == nil || b.Seal == nil {
		return a.Seal == b.Seal
	}
	return *a.Seal == *b.Seal
}
