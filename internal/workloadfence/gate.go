// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"math"
	"time"
)

// Prepare closes admission in the journal, even when a previously reserved
// command is still unresolved. An exact sequence is required to start a cycle.
func (o *Owner) Prepare(ctx context.Context, expected int64, pair Pair, controller string) (Snapshot, error) {
	if expected < 0 || !pair.valid() || !identityPattern.MatchString(controller) {
		return Snapshot{}, ErrInvalid
	}
	current, err := o.read(ctx, "")
	if err != nil {
		return Snapshot{}, err
	}
	next := Fence{Key: o.key, Pair: pair, Object: o.object, Epoch: 1, State: Closing,
		Gate: bootstrapGate, LastCommand: emptyCommand, ControllerIdentity: controller, RouteScope: o.routeScope()}
	if current.Fence != nil {
		old := current.Fence
		if old.Sequence != expected || old.State == Closing || old.Epoch == math.MaxInt64 || !pair.succeeds(old.Pair) {
			return Snapshot{}, ErrStale
		}
		if old.Pair.Generation == pair.Generation && old.ControllerIdentity != controller {
			return Snapshot{}, ErrDenied
		}
		next.Epoch, next.Gate, next.LastCommand = old.Epoch+1, old.Gate, old.LastCommand
		next.Pending = old.Pending
		// A previously reserved open can still win before the new close.
		// Its exact marker is the only alternative gate the close may see.
		if old.State == Opening && old.Seal != nil {
			next.PriorOpen = old.Seal.Patch.Gate
		}
	} else if expected != 0 {
		return Snapshot{}, ErrStale
	}
	if err := o.authority.AuthorizeGate(ctx, PrepareGate, o.key, pair, controller); err != nil {
		return Snapshot{}, err
	}
	return o.commit(ctx, expected, next, nil)
}

// BeginOpen starts a separate transition after the installed barrier was
// verified by the authority. Opening never resumes a reserved workload write.
func (o *Owner) BeginOpen(ctx context.Context, expected int64, controller string, barrier BarrierSubmission) (Snapshot, error) {
	if expected <= 0 || !identityPattern.MatchString(controller) {
		return Snapshot{}, ErrInvalid
	}
	current, err := o.read(ctx, "")
	if err != nil {
		return Snapshot{}, err
	}
	if current.Fence == nil || current.Fence.Sequence != expected || current.Fence.State != Installed {
		return Snapshot{}, ErrStale
	}
	next := *current.Fence
	if next.ControllerIdentity != controller {
		return Snapshot{}, ErrDenied
	}
	admission, err := o.openingAdmission(ctx, next.Pair, controller)
	if err != nil {
		return Snapshot{}, err
	}
	var activationDigest string
	switch {
	case admission.Base != nil && admission.Trusted == nil:
		base := *admission.Base
		next.BaseAdmission, activationDigest = &base, base.ActivationDigest
	case admission.Base == nil && admission.Trusted != nil:
		trusted := *admission.Trusted
		next.TrustedAdmission, activationDigest = &trusted, trusted.ActivationDigest
	default:
		return Snapshot{}, ErrUnavailable
	}
	expires, digest, err := o.verifyGateOpening(ctx, next, activationDigest, barrier)
	if err != nil {
		return Snapshot{}, err
	}
	next.State = Opening
	next.BarrierExpiresAt = expires
	next.BarrierDigest = digest
	if !next.hasAdmission() {
		return Snapshot{}, ErrUnavailable
	}
	return o.commit(ctx, expected, next, nil)
}

// AdvanceGate either rediscovers an issued seal, or durably records its exact
// preconditions. A write response alone cannot publish the new fence.
func (o *Owner) AdvanceGate(ctx context.Context, controller string, desired Pair) (Snapshot, error) {
	if !desired.valid() || !identityPattern.MatchString(controller) {
		return Snapshot{}, ErrInvalid
	}
	current, err := o.read(ctx, "")
	if err != nil {
		return Snapshot{}, err
	}
	if current.Fence == nil || (current.Fence.State != Closing && current.Fence.State != Opening) {
		return Snapshot{}, ErrStale
	}
	fence := *current.Fence
	if fence.State == Closing {
		// The current assignment may finish a superseded close, since a
		// closed gate grants no workload admission. It then prepares its own
		// pair against the durably settled state.
		if !fence.permitsClose(desired, controller) {
			return Snapshot{}, ErrDenied
		}
		if err := o.authority.AuthorizeGate(ctx, PrepareGate, o.key, desired, controller); err != nil {
			return Snapshot{}, err
		}
	} else if desired != fence.Pair || controller != fence.ControllerIdentity {
		return Snapshot{}, ErrDenied
	}
	observed, err := o.observeObject(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if fence.Seal != nil && observed.Gate == fence.Seal.Patch.Gate {
		return o.finishGate(ctx, fence, observed)
	}
	if (observed.Gate != fence.Gate && (fence.PriorOpen == "" || observed.Gate != fence.PriorOpen)) ||
		!fence.knowsCommand(observed.Command) {
		return Snapshot{}, ErrUnavailable
	}
	if fence.Seal == nil || fence.Seal.Patch.Before != observed {
		if fence.Seal != nil && fence.Seal.Patch.Before.ResourceVersion == observed.ResourceVersion {
			return Snapshot{}, ErrUnavailable
		}
		fence.Seal = &SealIntent{Patch: Patch{Before: observed, Gate: gateMarker(fence), Command: observed.Command}}
		prepared, err := o.commit(ctx, fence.Sequence, fence, nil)
		if err != nil {
			return Snapshot{}, err
		}
		fence = *prepared.Fence
	}
	if err := o.authorizeOpening(ctx, fence); err != nil {
		return Snapshot{}, err
	}
	verified, err := o.read(ctx, "")
	if err != nil {
		return Snapshot{}, err
	}
	if verified.Fence == nil || verified.Fence.Sequence != fence.Sequence {
		return Snapshot{}, ErrStale
	}
	if fence.State == Opening && (!sameAdmission(fence, *verified.Fence) ||
		!time.Now().Before(fence.BarrierExpiresAt)) {
		return Snapshot{}, ErrStale
	}
	// An exact gate seal can repeat. Its UID, version and both marker tests
	// are fixed. A replacement seal requires proof the old version is stale.
	dispatch := ctx
	if fence.State == Closing {
		dispatch = o.closingDispatchContext(ctx, desired, controller)
	} else {
		var cancel context.CancelFunc
		dispatch, cancel = context.WithDeadline(ctx, fence.BarrierExpiresAt)
		defer cancel()
	}
	_ = o.backend.Apply(dispatch, fence.Seal.Patch)
	observed, err = o.observeObject(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	return o.finishGate(ctx, fence, observed)
}

func (f Fence) permitsClose(desired Pair, controller string) bool {
	return desired.succeeds(f.Pair) && (desired.Generation != f.Pair.Generation || controller == f.ControllerIdentity)
}

func (o *Owner) finishGate(ctx context.Context, fence Fence, observed ObjectState) (Snapshot, error) {
	patch := fence.Seal.Patch
	if observed.Gate != patch.Gate || observed.Command != patch.Command || observed.ResourceVersion == patch.Before.ResourceVersion {
		return Snapshot{}, ErrUnavailable
	}
	if err := o.authorizeOpening(ctx, fence); err != nil {
		return Snapshot{}, err
	}
	terminal, err := o.commandOutcome(ctx, fence.Pending, observed)
	if err != nil {
		return Snapshot{}, err
	}
	if fence.State == Closing {
		verified, err := o.read(ctx, "")
		if err != nil {
			return Snapshot{}, err
		}
		if verified.Fence == nil || verified.Fence.Sequence != fence.Sequence {
			return Snapshot{}, ErrStale
		}
		fence.State = Installed
		fence.InstalledAt = verified.ReadAt
	} else {
		fence.State = Open
	}
	fence.Gate, fence.LastCommand, fence.PriorOpen = observed.Gate, observed.Command, ""
	fence.Pending, fence.Seal = nil, nil
	return o.commit(ctx, fence.Sequence, fence, terminal)
}

func (o *Owner) authorizeOpening(ctx context.Context, fence Fence) error {
	if fence.State == Opening {
		if !fence.hasBarrier() || !time.Now().Before(fence.BarrierExpiresAt) {
			return ErrStale
		}
		if err := o.verifyOpenAdmission(ctx, fence); err != nil {
			return err
		}
		if !time.Now().Before(fence.BarrierExpiresAt) {
			return ErrStale
		}
	}
	return nil
}

func (f Fence) knowsCommand(marker string) bool {
	return marker == f.LastCommand || (f.Pending != nil && marker == f.Pending.Patch.Command)
}

func gateMarker(f Fence) string {
	digest := hashIdentity(struct {
		Key   Key
		Pair  Pair
		Epoch int64
	}{f.Key, f.Pair, f.Epoch})
	if f.State == Opening {
		return "open-" + digest
	}
	return "closed-" + digest
}
