// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/store"
)

const maxTemplate = 512 << 10

type WorkRequest struct {
	ID                 string
	ControllerIdentity string
	ComponentID        string
	Pair               Pair
	ChangeDigest       string
	Retire             bool `json:",omitempty"`
	Deactivate         bool `json:",omitempty"`
	// Retirement restricts a read to one exact open retirement episode.
	Retirement *store.WorkloadRetirement `json:"-"`
}

// Execute admits one dispatch for a new command after durable reservation
// and fresh authorization. Exact replays only observe the existing command.
func (o *Owner) Execute(ctx context.Context, request WorkRequest) (_ Command, err error) {
	if !request.valid() {
		return Command{}, ErrInvalid
	}
	start, stage := time.Now(), "read"
	defer func() {
		if err != nil {
			// Never log the patch, the image, raw upstream errors or headers.
			slog.WarnContext(ctx, "workload command failed", "stage", stage,
				"elapsed_ms", time.Since(start).Milliseconds(), "context_done", ctx.Err() != nil)
		}
	}()
	if request.Deactivate && o.routed == nil {
		return Command{}, ErrDenied
	}
	current, err := o.read(ctx, request.ID)
	if err != nil {
		return Command{}, err
	}
	if current.Command != nil {
		stage = "existing"
		if current.Command.ControllerIdentity != request.ControllerIdentity {
			return Command{}, ErrDenied
		}
		if err := o.authority.AuthorizeGate(ctx, OpenGate, o.key, request.Pair, request.ControllerIdentity); err != nil {
			return Command{}, err
		}
		return o.replay(ctx, *current.Command, request)
	}
	if current.Fence == nil || current.Fence.State != Open || current.Fence.Pair != request.Pair ||
		current.Fence.ControllerIdentity != request.ControllerIdentity || current.Fence.Pending != nil || !current.Fence.hasBarrier() {
		return Command{}, ErrStale
	}
	fence := *current.Fence
	if !fence.hasAdmission() {
		return Command{}, ErrUnavailable
	}
	stage = "render"
	change, err := o.loadChange(ctx, request)
	if err != nil {
		return Command{}, err
	}
	if request.Retire || request.Deactivate {
		previous, err := o.latestInstalledCommand(ctx, fence, request.ComponentID)
		if err != nil {
			return Command{}, err
		}
		if previous.Patch.Workload.Retire || (request.Retire && previous.Pair.Revision >= request.Pair.Revision) ||
			(request.Deactivate && !validCommandRoute(o.key, o.object, o.routeScope(), *previous)) {
			return Command{}, ErrStale
		}
	}
	preserveTemplate := request.Deactivate || (request.Retire && fence.TrustedAdmission != nil)
	stage = "preconditions"
	observed, templateDigest, err := o.workloadPreconditions(ctx, preserveTemplate)
	if err != nil || observed.Gate != fence.Gate || observed.Command != fence.LastCommand {
		return Command{}, ErrUnavailable
	}
	reservation, err := o.readRouteReservation(ctx, request)
	if err != nil {
		return Command{}, err
	}
	patch := Patch{Before: observed, Gate: observed.Gate, Command: commandMarker(o.key, request, reservation),
		Workload: &change, BeforeTemplateDigest: templateDigest}
	command := Command{ID: request.ID, ControllerIdentity: request.ControllerIdentity, ComponentID: request.ComponentID,
		Pair: request.Pair, ChangeDigest: request.ChangeDigest, Patch: patch, State: Reserved, Rollout: reservation}
	stage = "admission"
	decision, err := o.authorizeDispatch(ctx, fence, request, command)
	if err != nil {
		return Command{}, err
	}
	command.TrustedImage = decision
	command.IntentDigest, err = commandIntentDigest(patch, reservation, decision)
	if err != nil {
		return Command{}, ErrInvalid
	}
	stage = "reservation"
	fence.Pending = &command
	prepared, err := o.commit(ctx, fence.Sequence, fence, &command)
	if err != nil {
		return Command{}, err
	}
	// Recheck the frozen command after its reservation becomes durable.
	// A fresh check can shorten the recorded lease but cannot extend it.
	stage = "confirm-admission"
	dispatch := ctx
	var deadline time.Time
	if decision != nil {
		deadline = decision.ExpiresAt
		if !prepared.ReadAt.Before(deadline) || !time.Now().Before(deadline) {
			return Command{}, ErrStale
		}
		var cancel context.CancelFunc
		dispatch, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	fresh, err := o.authorizeDispatch(dispatch, *prepared.Fence, request, command)
	if err != nil {
		return Command{}, err
	}
	if !sameTrustedImageBinding(decision, fresh) {
		return Command{}, ErrStale
	}
	if fresh != nil && fresh.ExpiresAt.Before(deadline) {
		var cancel context.CancelFunc
		deadline = fresh.ExpiresAt
		dispatch, cancel = context.WithDeadline(dispatch, deadline)
		defer cancel()
	}
	stage = "confirm-reservation"
	verified, err := o.read(dispatch, "")
	if err != nil {
		return Command{}, err
	}
	if verified.Fence == nil || verified.Fence.Sequence != prepared.Fence.Sequence ||
		!sameAdmission(*verified.Fence, *prepared.Fence) || !sameJournalCommand(&command, verified.Fence.Pending) ||
		(!deadline.IsZero() && (!verified.ReadAt.Before(deadline) || !time.Now().Before(deadline))) {
		return Command{}, ErrStale
	}
	if err := dispatch.Err(); err != nil {
		return Command{}, err
	}
	// Native success, stale version and a lost response all go through the
	// same point read. An existing reservation cannot dispatch again.
	stage = "readback"
	if applyErr := o.backend.Apply(dispatch, patch); applyErr != nil {
		stage = "apply-and-readback"
	}
	return o.replay(ctx, command, request)
}

// RecoverExisting resolves an existing apply command from its journal and
// native outcome evidence. A pending routed command requires the same route
// reservation before settlement. Recovery never dispatches a workload patch.
func (o *Owner) RecoverExisting(ctx context.Context, request WorkRequest) (*Command, error) {
	if !request.valid() || request.Retire || request.Deactivate {
		return nil, ErrInvalid
	}
	if o.routed != nil && o.routed.ComponentID != request.ComponentID {
		return nil, ErrDenied
	}
	authorize := func() error {
		return o.authority.AuthorizeGate(ctx, OpenGate, o.key, request.Pair, request.ControllerIdentity)
	}
	if err := authorize(); err != nil {
		return nil, err
	}
	current, err := o.read(ctx, request.ID)
	if err != nil {
		return nil, err
	}
	fence := current.Fence
	if fence == nil || fence.Pair != request.Pair || fence.ControllerIdentity != request.ControllerIdentity ||
		fence.State != Open || !fence.hasBarrier() {
		return nil, ErrStale
	}
	if current.Command == nil {
		if fence.Pending != nil && fence.Pending.ID == request.ID {
			return nil, ErrUnavailable
		}
		return nil, authorize()
	}
	if err := o.validateReplay(*current.Command, request); err != nil {
		return nil, err
	}
	switch current.Command.State {
	case Committed, Stopped:
		if err := authorize(); err != nil {
			return nil, err
		}
		return current.Command, nil
	case Reserved:
		confirm := authorize
		if reservation := current.Command.Rollout; reservation != nil {
			confirm = func() error {
				live, err := o.readRouteReservation(ctx, request)
				if err != nil {
					return err
				}
				if live == nil || *live != *reservation {
					return ErrConflict
				}
				return authorize()
			}
		}
		terminal, err := o.settleReservation(ctx, current, confirm)
		if err != nil {
			return nil, err
		}
		return &terminal, nil
	default:
		return nil, ErrUnavailable
	}
}

func (o *Owner) validateReplay(command Command, request WorkRequest) error {
	if command.ControllerIdentity != request.ControllerIdentity {
		return ErrDenied
	}
	if command.Pair != request.Pair || command.ComponentID != request.ComponentID || command.ChangeDigest != request.ChangeDigest ||
		command.Patch.Workload == nil || command.Patch.Workload.Retire != request.Retire || command.Patch.Workload.Deactivate != request.Deactivate ||
		!validCommandRoute(o.key, o.object, o.routeScope(), command) {
		return ErrConflict
	}
	return nil
}

func (o *Owner) replay(ctx context.Context, command Command, request WorkRequest) (Command, error) {
	if err := o.validateReplay(command, request); err != nil {
		return Command{}, err
	}
	if command.State != Reserved {
		return command, nil
	}
	current, err := o.read(ctx, request.ID)
	if err != nil {
		return Command{}, err
	}
	if current.Command == nil || current.Fence == nil {
		return Command{}, ErrUnavailable
	}
	if current.Command.State != Reserved {
		return *current.Command, nil
	}
	return o.settleReservation(ctx, current, nil)
}

func (o *Owner) settleReservation(ctx context.Context, current Snapshot, authorize func() error) (Command, error) {
	fence := *current.Fence
	if fence.Pending == nil || fence.State != Open || !sameJournalCommand(fence.Pending, current.Command) {
		return Command{}, ErrUnavailable
	}
	observed, err := o.observeObject(ctx)
	if err != nil || observed.Gate != fence.Gate {
		return Command{}, ErrUnavailable
	}
	terminal, err := o.commandOutcome(ctx, fence.Pending, observed)
	if err != nil {
		return Command{}, err
	}
	if authorize != nil {
		if err := authorize(); err != nil {
			return Command{}, err
		}
	}
	fence.LastCommand, fence.Pending = observed.Command, nil
	result, err := o.commit(ctx, fence.Sequence, fence, terminal)
	if err != nil {
		return Command{}, err
	}
	return *result.Command, nil
}

func (o *Owner) commandOutcome(ctx context.Context, pending *Command, observed ObjectState) (*Command, error) {
	if pending == nil {
		return nil, nil
	}
	if pending.Patch.Before.Object != observed.Object || pending.Patch.Before.ResourceVersion == observed.ResourceVersion {
		return nil, ErrUnavailable
	}
	terminal := *pending
	switch observed.Command {
	case pending.Patch.Command:
		if pending.TrustedImage != nil {
			reader, ok := o.backend.(ApplicationImageReader)
			if !ok {
				return nil, ErrUnavailable
			}
			state, image, err := reader.ReadApplicationImage(ctx)
			if err != nil || state != observed || image != pending.TrustedImage.NativeImage {
				return nil, ErrUnavailable
			}
		}
		if pending.Patch.Workload != nil && (pending.Patch.Workload.Deactivate ||
			(pending.Patch.Workload.Retire && pending.Patch.BeforeTemplateDigest != "")) {
			state, err := o.observeDeactivation(ctx)
			if err != nil || state.ObjectState != observed || state.Replicas != 0 ||
				state.TemplateDigest != pending.Patch.BeforeTemplateDigest {
				return nil, ErrUnavailable
			}
		}
		terminal.State = Committed
	case pending.Patch.Before.Command:
		terminal.State = Stopped
	default:
		return nil, ErrUnavailable
	}
	terminal.Outcome = &observed
	return &terminal, nil
}

func (o *Owner) workloadPreconditions(ctx context.Context, preserveTemplate bool) (ObjectState, string, error) {
	if preserveTemplate {
		state, err := o.observeDeactivation(ctx)
		return state.ObjectState, state.TemplateDigest, err
	}
	state, err := o.observeObject(ctx)
	return state, "", err
}

func (o *Owner) observeDeactivation(ctx context.Context) (DeactivationState, error) {
	reader, ok := o.backend.(DeactivationReader)
	if !ok {
		return DeactivationState{}, ErrUnavailable
	}
	state, err := reader.ReadDeactivation(ctx)
	if err != nil || !o.validObjectState(state.ObjectState) || state.Replicas < 0 || !digestPattern.MatchString(state.TemplateDigest) {
		return DeactivationState{}, ErrUnavailable
	}
	return state, nil
}

func (o *Owner) loadChange(ctx context.Context, request WorkRequest) (WorkloadChange, error) {
	change, err := o.authority.LoadChange(ctx, o.key, request)
	if err != nil {
		return WorkloadChange{}, err
	}
	canonical, digest, err := NormalizeChange(change)
	if err != nil || canonical.Retire != request.Retire || canonical.Deactivate != request.Deactivate || digest != request.ChangeDigest {
		return WorkloadChange{}, ErrDenied
	}
	return canonical, nil
}

// NormalizeChange gives trusted render and dispatch the same intent digest.
func NormalizeChange(change WorkloadChange) (WorkloadChange, string, error) {
	if change.Retire || change.Deactivate {
		// The journal decodes a nil RawMessage as the literal JSON null.
		if (change.Retire && change.Deactivate) || change.Replicas != 0 || (len(change.Template) != 0 && string(change.Template) != "null") {
			return WorkloadChange{}, "", ErrInvalid
		}
		change.Template = nil
		digest, err := canonicalDigest(change)
		return change, digest, err
	}
	if change.Replicas < 0 || len(change.Template) < 2 || len(change.Template) > maxTemplate {
		return WorkloadChange{}, "", ErrInvalid
	}
	canonical, err := jcs.Transform(change.Template)
	if err != nil || len(canonical) < 2 || canonical[0] != '{' {
		return WorkloadChange{}, "", ErrInvalid
	}
	change.Template = canonical
	digest, err := canonicalDigest(change)
	return change, digest, err
}

func canonicalDigest(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return "sha256:" + hashBytes(canonical), nil
}

func commandIntentDigest(patch Patch, reservation *RouteReservation, decision *TrustedImageDecision) (string, error) {
	if decision != nil {
		raw, err := encodeJournal(struct {
			Patch        Patch
			Rollout      *RouteReservation `json:",omitempty"`
			TrustedImage TrustedImageDecision
		}{patch, reservation, *decision})
		if err != nil {
			return "", err
		}
		return "sha256:" + hashBytes(raw), nil
	}
	if reservation == nil {
		return canonicalDigest(patch)
	}
	raw, err := encodeJournal(struct {
		Patch   Patch
		Rollout RouteReservation
	}{patch, *reservation})
	if err != nil {
		return "", err
	}
	return "sha256:" + hashBytes(raw), nil
}

func commandMarker(key Key, request WorkRequest, reservation *RouteReservation) string {
	return "cmd-" + hashIdentity(struct {
		Key     Key
		Request WorkRequest
		Rollout *RouteReservation `json:",omitempty"`
	}{key, request, reservation})
}

func (r WorkRequest) valid() bool {
	return r.Retirement == nil && !(r.Retire && r.Deactivate) && identityPattern.MatchString(r.ID) && identityPattern.MatchString(r.ControllerIdentity) &&
		identityPattern.MatchString(r.ComponentID) && r.Pair.valid() && r.Pair.Revision > 0 && digestPattern.MatchString(r.ChangeDigest)
}
