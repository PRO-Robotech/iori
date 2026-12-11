// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/routeledger"
)

// RoutePermitReader is an independently authenticated reader of the route
// ledger. A controller-supplied reservation cannot authorize a workload write.
type RoutePermitReader interface {
	ReadReservedSlotEdit(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
		targetID, commandID, changeDigest string) (routeledger.SlotEdit, error)
}

type RoutedSlotConfig struct {
	Scope       routeledger.Scope
	ComponentID string
	Permits     RoutePermitReader
}

type RouteReservation struct {
	Scope routeledger.Scope
	Edit  routeledger.SlotEdit
}

// NewRoutedOwner binds a protected Deployment to one route. The first journal
// fence pins this scope permanently for the physical workload writer.
func NewRoutedOwner(key Key, object Object, journal Journal, backend Backend, authority Authority,
	proofs BarrierTrust, routed RoutedSlotConfig) (*Owner, error) {
	if !routeScopeMatchesKey(routed.Scope, key) || !identityPattern.MatchString(routed.ComponentID) || routed.Permits == nil {
		return nil, ErrInvalid
	}
	owner, err := NewOwner(key, object, journal, backend, authority, proofs)
	if err != nil {
		return nil, err
	}
	owner.routed = &routed
	return owner, nil
}

func (o *Owner) readRouteReservation(ctx context.Context, request WorkRequest) (*RouteReservation, error) {
	if o.routed == nil {
		return nil, nil
	}
	if request.ComponentID != o.routed.ComponentID {
		return nil, ErrDenied
	}
	fence := routeFence(request.Pair, request.ControllerIdentity)
	edit, err := o.routed.Permits.ReadReservedSlotEdit(ctx, o.routed.Scope, fence, o.key.TargetID, request.ID, request.ChangeDigest)
	if err != nil {
		if errors.Is(err, routeledger.ErrInvalid) || errors.Is(err, routeledger.ErrConflict) || errors.Is(err, routeledger.ErrStale) {
			return nil, ErrDenied
		}
		return nil, ErrUnavailable
	}
	if !validSlotEdit(o.key, o.object, edit) || edit.Fence != fence || edit.Change.CommandID != request.ID ||
		edit.Change.ChangeDigest != request.ChangeDigest {
		return nil, ErrDenied
	}
	return &RouteReservation{Scope: o.routed.Scope, Edit: edit}, nil
}

// ConfirmSlotSettlement is a read-only authority for the route owner. The
// caller's dedicated owner-to-owner transport pins the authorized route scope.
// An unknown response is never converted into proof that a command stopped.
func (o *Owner) ConfirmSlotSettlement(ctx context.Context, scope routeledger.Scope, edit routeledger.SlotEdit) (routeledger.SlotEditResult, error) {
	if o.routed == nil || o.routed.Scope != scope || !validSlotEdit(o.key, o.object, edit) {
		return "", ErrDenied
	}
	first, err := o.read(ctx, edit.Change.CommandID)
	if err != nil || first.Fence == nil {
		return "", ErrUnavailable
	}
	if first.Command != nil {
		command := *first.Command
		expected := RouteReservation{Scope: scope, Edit: edit}
		if !validCommandRoute(o.key, o.object, o.routeScope(), command) || *command.Rollout != expected ||
			command.ComponentID != o.routed.ComponentID {
			return "", ErrConflict
		}
		outcome := command.Outcome
		if outcome == nil || outcome.Object != o.object || outcome.ResourceVersion == "" ||
			outcome.ResourceVersion == command.Patch.Before.ResourceVersion || !identityPattern.MatchString(outcome.Gate) {
			return "", ErrUnavailable
		}
		switch {
		case command.State == Committed && outcome.Command == command.Patch.Command:
			if command.Patch.Workload.Deactivate {
				return routeledger.SlotDeactivated, nil
			}
			return routeledger.SlotApplied, nil
		case command.State == Stopped && outcome.Command == command.Patch.Before.Command:
			return routeledger.SlotStopped, nil
		default:
			return "", ErrUnavailable
		}
	}
	if err := o.confirmUnissuedSlotEdit(ctx, first, edit); err != nil {
		return "", err
	}
	return routeledger.SlotStopped, nil
}

func (o *Owner) confirmUnissuedSlotEdit(ctx context.Context, first Snapshot, edit routeledger.SlotEdit) error {
	old := Pair{Generation: edit.Fence.Generation, Revision: edit.Fence.Revision, TargetsDigest: edit.Fence.TargetsDigest}
	current := first.Fence
	if !current.Pair.succeeds(old) || current.Pair == old || current.Pending != nil || current.Seal != nil ||
		current.InstalledAt.IsZero() || first.ReadAt.Before(current.InstalledAt) {
		return ErrUnavailable
	}
	action := PrepareGate
	switch current.State {
	case Installed:
	case Open:
		if !current.hasBarrier() {
			return ErrUnavailable
		}
		action = OpenGate
	default:
		return ErrUnavailable
	}
	physical, err := o.observeObject(ctx)
	if err != nil || physical.Gate != current.Gate || physical.Command != current.LastCommand {
		return ErrUnavailable
	}
	if err := o.authority.AuthorizeGate(ctx, action, o.key, current.Pair, current.ControllerIdentity); err != nil {
		return ErrUnavailable
	}
	last, err := o.read(ctx, edit.Change.CommandID)
	if err != nil || last.Command != nil || last.Fence == nil || last.Fence.Sequence != current.Sequence ||
		last.ReadAt.Before(first.ReadAt) {
		return ErrUnavailable
	}
	return nil
}

func routeScopeMatchesKey(scope routeledger.Scope, key Key) bool {
	return scope.Valid() && scope.InstallationID == key.InstallationID && scope.Address == key.Address
}

func sameRouteScope(left, right *routeledger.Scope) bool {
	return left == right || (left != nil && right != nil && *left == *right)
}

func validSlotEdit(key Key, object Object, edit routeledger.SlotEdit) bool {
	slot := routeledger.DeploymentSlot{TargetID: key.TargetID, ClusterID: object.ClusterID,
		NamespaceUID: object.NamespaceUID, DeploymentUID: object.UID}
	return edit.Slot == slot && edit.Change.TargetID == key.TargetID && edit.Epoch > 0 &&
		edit.Change.PreviousEpoch == edit.Epoch-1 && edit.Fence.Generation > 0 && edit.Fence.Revision > 0 &&
		identityPattern.MatchString(edit.Fence.ControllerID) && digestPattern.MatchString(edit.Fence.TargetsDigest) &&
		identityPattern.MatchString(edit.Change.CommandID) && digestPattern.MatchString(edit.Change.ChangeDigest)
}

// RoutedCommandMarker identifies the non-retirement Deployment template write
// for an applied reservation. An observer must obtain the reservation from the
// route authority and independently pin the object before using the marker.
func RoutedCommandMarker(key Key, object Object, componentID string, reservation RouteReservation) (string, error) {
	edit := reservation.Edit
	request := WorkRequest{
		ID: edit.Change.CommandID, ControllerIdentity: edit.Fence.ControllerID, ComponentID: componentID,
		Pair:         Pair{Generation: edit.Fence.Generation, Revision: edit.Fence.Revision, TargetsDigest: edit.Fence.TargetsDigest},
		ChangeDigest: edit.Change.ChangeDigest,
	}
	if !validKey(key) || !validObject(object) || !routeScopeMatchesKey(reservation.Scope, key) ||
		!validSlotEdit(key, object, edit) || !request.valid() {
		return "", ErrInvalid
	}
	_, deactivationDigest, err := NormalizeChange(WorkloadChange{Deactivate: true})
	if err != nil || request.ChangeDigest == deactivationDigest {
		return "", ErrInvalid
	}
	return commandMarker(key, request, &reservation), nil
}

func routeFence(pair Pair, controller string) routeledger.Fence {
	return routeledger.Fence{Generation: pair.Generation, Revision: pair.Revision, TargetsDigest: pair.TargetsDigest, ControllerID: controller}
}

func validCommandRoute(key Key, object Object, scope *routeledger.Scope, command Command) bool {
	if change := command.Patch.Workload; change != nil && change.Deactivate {
		_, digest, err := NormalizeChange(*change)
		if scope == nil || err != nil || digest != command.ChangeDigest || !digestPattern.MatchString(command.Patch.BeforeTemplateDigest) {
			return false
		}
	} else if command.Patch.BeforeTemplateDigest != "" &&
		(command.Patch.Workload == nil || !command.Patch.Workload.Retire || !digestPattern.MatchString(command.Patch.BeforeTemplateDigest)) {
		return false
	}
	reservation := command.Rollout
	if scope == nil || reservation == nil {
		if scope != nil || reservation != nil {
			return false
		}
		if command.TrustedImage == nil {
			return true
		}
		digest, err := commandIntentDigest(command.Patch, nil, command.TrustedImage)
		return err == nil && command.IntentDigest == digest
	}
	edit := reservation.Edit
	if reservation.Scope != *scope || !validSlotEdit(key, object, edit) || edit.Fence != routeFence(command.Pair, command.ControllerIdentity) ||
		edit.Change.CommandID != command.ID || edit.Change.ChangeDigest != command.ChangeDigest || command.Patch.Workload == nil {
		return false
	}
	digest, err := commandIntentDigest(command.Patch, reservation, command.TrustedImage)
	return err == nil && command.IntentDigest == digest
}
