// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type rolloutOwner interface {
	EnableRolloutSlots(context.Context, routeledger.Fence) error
	ReadRolloutProgress(context.Context, routeledger.Fence) (routeledger.RolloutProgress, error)
	ReadSlotProgress(context.Context, routeledger.Fence, string) (routeledger.SlotProgress, error)
	ReserveSlotEdit(context.Context, routeledger.Fence, routeledger.SlotChange) (routeledger.SlotEdit, error)
	SettleSlotEdit(context.Context, routeledger.Fence, routeledger.SlotEdit) error
}

type rolloutWire struct {
	PoolCommandID string            `json:"poolCommandId,omitempty"`
	Slots         []rolloutSlotWire `json:"slots"`
}

type rolloutSlotWire struct {
	slotWire
	Accepting bool    `json:"accepting"`
	InFlight  decimal `json:"inFlight"`
}

type slotWire struct {
	TargetID      string                     `json:"targetId"`
	ClusterID     string                     `json:"clusterId"`
	NamespaceUID  string                     `json:"namespaceUid"`
	DeploymentUID string                     `json:"deploymentUid"`
	Epoch         decimal                    `json:"epoch"`
	Edit          *slotEditWire              `json:"edit,omitempty"`
	Result        routeledger.SlotEditResult `json:"result,omitempty"`
	SettledAt     string                     `json:"settledAt,omitempty"`
}

type slotEditWire struct {
	Pair         pairWire `json:"pair"`
	ControllerID string   `json:"controllerId"`
	CommandID    string   `json:"commandId"`
	ChangeDigest string   `json:"changeDigest"`
}

func slotResult(progress routeledger.SlotProgress) *slotWire {
	slot := &slotWire{TargetID: progress.TargetID, ClusterID: progress.ClusterID, NamespaceUID: progress.NamespaceUID,
		DeploymentUID: progress.DeploymentUID, Epoch: decimal(progress.Epoch), Result: progress.Result}
	if progress.Edit != nil {
		e := progress.Edit
		slot.Edit = &slotEditWire{Pair: pairWire{Generation: decimal(e.Fence.Generation), Revision: decimal(e.Fence.Revision),
			TargetsDigest: e.Fence.TargetsDigest}, ControllerID: e.Fence.ControllerID, CommandID: e.Change.CommandID, ChangeDigest: e.Change.ChangeDigest}
	}
	if progress.SettledAt != nil {
		slot.SettledAt = progress.SettledAt.UTC().Format(timeLayout)
	}
	return slot
}

func rolloutResult(progress routeledger.RolloutProgress) (*rolloutWire, error) {
	if len(progress.Slots) != 2 || progress.Slots[0].TargetID >= progress.Slots[1].TargetID ||
		progress.Slots[0].DeploymentUID == progress.Slots[1].DeploymentUID {
		return nil, routeledger.ErrUnavailable
	}
	accepting := 0
	result := &rolloutWire{PoolCommandID: progress.PoolCommandID, Slots: make([]rolloutSlotWire, 0, len(progress.Slots))}
	for _, slot := range progress.Slots {
		if slot.InFlight < 0 || !jwsv1.ValidID(slot.TargetID) || !jwsv1.ValidID(slot.ClusterID) ||
			!jwsv1.ValidID(slot.NamespaceUID) || !jwsv1.ValidID(slot.DeploymentUID) {
			return nil, routeledger.ErrUnavailable
		}
		if slot.Accepting {
			accepting++
		}
		result.Slots = append(result.Slots, rolloutSlotWire{slotWire: *slotResult(slot.SlotProgress),
			Accepting: slot.Accepting, InFlight: decimal(slot.InFlight)})
	}
	if accepting > 1 || (accepting == 1) != (progress.PoolCommandID != "") ||
		(progress.PoolCommandID != "" && !jwsv1.ValidID(progress.PoolCommandID)) {
		return nil, routeledger.ErrUnavailable
	}
	return result, nil
}

func (h *handler) dispatchRollout(ctx context.Context, fence routeledger.Fence, request request, reply response) (response, error) {
	if h.rollout == nil {
		return response{}, routeledger.ErrInvalid
	}
	switch request.action {
	case enableRollout:
		return reply, h.rollout.EnableRolloutSlots(ctx, fence)
	case readRollout:
		progress, err := h.rollout.ReadRolloutProgress(ctx, fence)
		if err != nil {
			return response{}, err
		}
		reply.Gate, err = gateResult(fence, progress.FenceState, false)
		if err != nil {
			return response{}, err
		}
		reply.Rollout, err = rolloutResult(progress)
		return reply, err
	case readSlot:
		progress, err := h.rollout.ReadSlotProgress(ctx, fence, request.targetID)
		if err != nil {
			return response{}, err
		}
		reply.Slot = slotResult(progress)
		return reply, nil
	case reserveSlot:
		e, err := h.rollout.ReserveSlotEdit(ctx, fence, routeledger.SlotChange{TargetID: request.targetID,
			CommandID: request.commandID, ChangeDigest: request.changeDigest, PreviousEpoch: int64(request.slotEpoch)})
		if err != nil {
			return response{}, err
		}
		reply.Slot = slotResult(routeledger.SlotProgress{DeploymentSlot: e.Slot, Epoch: e.Epoch, Edit: &e})
		return reply, nil
	case settleSlot:
		progress, err := h.rollout.ReadSlotProgress(ctx, fence, request.targetID)
		if err != nil {
			return response{}, err
		}
		e := progress.Edit
		if e == nil || e.Epoch != int64(request.slotEpoch) || e.Change.CommandID != request.commandID ||
			e.Change.ChangeDigest != request.changeDigest {
			return response{}, routeledger.ErrStale
		}
		return reply, h.rollout.SettleSlotEdit(ctx, fence, *e)
	default:
		return response{}, routeledger.ErrInvalid
	}
}
