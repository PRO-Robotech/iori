// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

const initialEdgeVersion = 1

type routedSlotEdit struct {
	Pair         pair   `json:"pair"`
	ControllerID string `json:"controllerId"`
	CommandID    string `json:"commandId"`
	ChangeDigest string `json:"changeDigest"`
}

type routedSlot struct {
	RoutedBootstrapSlot
	Epoch     int64                      `json:"epoch,string"`
	Edit      *routedSlotEdit            `json:"edit,omitempty"`
	Result    routeledger.SlotEditResult `json:"result,omitempty"`
	SettledAt string                     `json:"settledAt,omitempty"`
}

func (slot routedSlot) virgin() bool {
	return slot.Epoch == 0 && slot.Edit == nil && slot.Result == "" && slot.SettledAt == ""
}

func (slot routedSlot) matches(physical RoutedBootstrapSlot, edit routedSlotEdit) bool {
	if slot.RoutedBootstrapSlot != physical || slot.Epoch != 1 || slot.Edit == nil || *slot.Edit != edit {
		return false
	}
	if slot.Result == "" {
		return slot.SettledAt == ""
	}
	_, valid := parseOwnerTime(slot.SettledAt)
	return valid && slot.Result.Valid()
}

func (slot routedSlot) validFor(current pair, controller string) bool {
	if slot.virgin() {
		return true
	}
	if slot.Epoch < 1 || slot.Edit == nil {
		return false
	}
	edit := slot.Edit
	if !edit.Pair.valid() || edit.Pair.Revision <= 0 ||
		edit.Pair.Generation > current.Generation || edit.Pair.Revision > current.Revision ||
		(edit.Pair.Generation == current.Generation &&
			(edit.ControllerID != controller || edit.Pair.Digest != current.Digest)) ||
		!jwsv1.ValidID(edit.ControllerID) || !jwsv1.ValidID(edit.CommandID) || !digestPattern.MatchString(edit.ChangeDigest) {
		return false
	}
	if slot.Result == "" {
		return slot.SettledAt == ""
	}
	_, valid := parseOwnerTime(slot.SettledAt)
	return valid && slot.Result.Valid()
}

type rolloutSlot struct {
	routedSlot
	Accepting *bool `json:"accepting"`
	InFlight  int64 `json:"inFlight,string"`
}

type routeRollout struct {
	PoolCommandID string        `json:"poolCommandId,omitempty"`
	Slots         []rolloutSlot `json:"slots"`
}

type rolloutProgress struct {
	gate
	routeRollout
}

func (b installedRoutedBootstrap) readRollout(ctx context.Context, p pair) (rolloutProgress, error) {
	request := action("read-rollout", p)
	fields, err := b.route.call(ctx, request)
	if err != nil {
		return rolloutProgress{}, err
	}
	var result rolloutProgress
	if len(fields) != 4 || !jwsv1.DecodeCanonical(fields["gate"], &result.gate) ||
		!jwsv1.DecodeCanonical(fields["rollout"], &result.routeRollout) || result.Pair != p ||
		result.Open == nil || !*result.Open || result.EdgeVersion < initialEdgeVersion ||
		result.RemovedAtRevision != 0 || len(result.Slots) != 2 {
		return rolloutProgress{}, b.route.replyError(request, errOwnerResponse)
	}
	accepting := 0
	for i, slot := range result.Slots {
		if slot.RoutedBootstrapSlot != b.Slots[i] || slot.Accepting == nil || slot.InFlight < 0 ||
			!slot.validFor(p, b.route.ControllerID) ||
			((*slot.Accepting || slot.InFlight > 0) && slot.Result != routeledger.SlotApplied) {
			return rolloutProgress{}, b.route.replyError(request, errOwnerResponse)
		}
		if *slot.Accepting {
			accepting++
		}
	}
	if accepting > 1 || (accepting == 1) != (result.PoolCommandID != "") ||
		(result.PoolCommandID != "" && (!jwsv1.ValidID(result.PoolCommandID) || result.EdgeVersion == initialEdgeVersion)) {
		return rolloutProgress{}, b.route.replyError(request, errOwnerResponse)
	}
	return result, nil
}

func (o Owner) routeAck(ctx context.Context, request ownerRequest) error {
	fields, err := o.call(ctx, request)
	if err == nil && len(fields) != 2 {
		return o.replyError(request, errOwnerResponse)
	}
	return err
}
