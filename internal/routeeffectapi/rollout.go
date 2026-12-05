// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/routeledger"
)

type rolloutOwner interface {
	EnableRolloutSlots(context.Context, routeledger.Fence) error
	ReadSlotProgress(context.Context, routeledger.Fence, string) (routeledger.SlotProgress, error)
	ReserveSlotEdit(context.Context, routeledger.Fence, routeledger.SlotChange) (routeledger.SlotEdit, error)
	SettleSlotEdit(context.Context, routeledger.Fence, routeledger.SlotEdit) error
}

type slotWire struct {
	TargetID      string        `json:"targetId"`
	ClusterID     string        `json:"clusterId"`
	NamespaceUID  string        `json:"namespaceUid"`
	DeploymentUID string        `json:"deploymentUid"`
	Epoch         decimal       `json:"epoch"`
	Edit          *slotEditWire `json:"edit,omitempty"`
	Result        string        `json:"result,omitempty"`
	SettledAt     string        `json:"settledAt,omitempty"`
}

type slotEditWire struct {
	Pair         pairWire `json:"pair"`
	ControllerID string   `json:"controllerId"`
	CommandID    string   `json:"commandId"`
	ChangeDigest string   `json:"changeDigest"`
}

func slotResult(progress routeledger.SlotProgress) *slotWire {
	slot := &slotWire{TargetID: progress.TargetID, ClusterID: progress.ClusterID, NamespaceUID: progress.NamespaceUID,
		DeploymentUID: progress.DeploymentUID, Epoch: decimal(progress.Epoch), Result: string(progress.Result)}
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

func (h *handler) dispatchRollout(ctx context.Context, fence routeledger.Fence, request request, reply response) (response, error) {
	if h.rollout == nil {
		return response{}, routeledger.ErrInvalid
	}
	switch request.action {
	case enableRollout:
		return reply, h.rollout.EnableRolloutSlots(ctx, fence)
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
