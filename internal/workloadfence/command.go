// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"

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
func (o *Owner) Execute(ctx context.Context, request WorkRequest) (Command, error) {
	if !request.valid() {
		return Command{}, ErrInvalid
	}
	if request.Deactivate && o.routed == nil {
		return Command{}, ErrDenied
	}
	current, err := o.read(ctx, request.ID)
	if err != nil {
		return Command{}, err
	}
	if current.Command != nil {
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
	if !fence.BaseAdmission.matches(fence) {
		return Command{}, ErrUnavailable
	}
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
	observed, templateDigest, err := o.workloadPreconditions(ctx, request.Deactivate)
	if err != nil || observed.Gate != fence.Gate || observed.Command != fence.LastCommand {
		return Command{}, ErrUnavailable
	}
	reservation, err := o.readRouteReservation(ctx, request)
	if err != nil {
		return Command{}, err
	}
	patch := Patch{Before: observed, Gate: observed.Gate, Command: commandMarker(o.key, request, reservation),
		Workload: &change, BeforeTemplateDigest: templateDigest}
	intentDigest, err := commandIntentDigest(patch, reservation)
	if err != nil {
		return Command{}, ErrInvalid
	}
	command := Command{ID: request.ID, ControllerIdentity: request.ControllerIdentity, ComponentID: request.ComponentID,
		Pair: request.Pair, ChangeDigest: request.ChangeDigest, IntentDigest: intentDigest, Patch: patch, State: Reserved, Rollout: reservation}
	if err := o.verifyBaseAdmission(ctx, fence); err != nil {
		return Command{}, err
	}
	fence.Pending = &command
	prepared, err := o.commit(ctx, fence.Sequence, fence, &command)
	if err != nil {
		return Command{}, err
	}
	// The render is immutable by this point. Recheck admission without
	// asking the plan owner for another zero-unresolved fence observation.
	if err := o.verifyBaseAdmission(ctx, *prepared.Fence); err != nil {
		return Command{}, err
	}
	verified, err := o.read(ctx, "")
	if err != nil {
		return Command{}, err
	}
	if verified.Fence == nil || verified.Fence.Sequence != prepared.Fence.Sequence ||
		!sameBaseAdmission(verified.Fence.BaseAdmission, prepared.Fence.BaseAdmission) {
		return Command{}, ErrStale
	}
	// Native success, stale version and a lost response all go through the
	// same point read. An existing reservation cannot dispatch again.
	_ = o.backend.Apply(ctx, patch)
	return o.replay(ctx, command, request)
}

func (o *Owner) replay(ctx context.Context, command Command, request WorkRequest) (Command, error) {
	if command.ControllerIdentity != request.ControllerIdentity {
		return Command{}, ErrDenied
	}
	if command.Pair != request.Pair || command.ComponentID != request.ComponentID || command.ChangeDigest != request.ChangeDigest ||
		command.Patch.Workload == nil || command.Patch.Workload.Retire != request.Retire || command.Patch.Workload.Deactivate != request.Deactivate ||
		!validCommandRoute(o.key, o.object, o.routeScope(), command) {
		return Command{}, ErrConflict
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
	fence := *current.Fence
	if fence.Pending == nil || fence.Pending.ID != request.ID || fence.State != Open {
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
		if pending.Patch.Workload != nil && pending.Patch.Workload.Deactivate {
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

func (o *Owner) workloadPreconditions(ctx context.Context, deactivate bool) (ObjectState, string, error) {
	if deactivate {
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

func commandIntentDigest(patch Patch, reservation *RouteReservation) (string, error) {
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
