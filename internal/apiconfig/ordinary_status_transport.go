// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/store"
)

// The installed sampler needs time for the closing reads, Pod WATCH and WAL
// confirmation. Each RPC stays shorter than the original snapshot window.
const (
	installationOrdinarySampleServerTimeout = 10 * time.Second
	installationOrdinarySampleClientTimeout = installationOrdinarySampleServerTimeout + time.Second
	installationOrdinarySampleWriteTimeout  = installationOrdinarySampleServerTimeout + 3*time.Second
)

type ordinaryStatusObserver struct {
	client *rolloutbridge.OrdinarySampleClient
}

func newOrdinaryStatusObserver(trust ownerhttp.Config, installationID string, address store.Address,
	evidenceTargetID, componentID string,
) (assignmentcontroller.OrdinaryStatusObserver, error) {
	client, err := rolloutbridge.NewOrdinarySampleClient(trust, rolloutbridge.OrdinarySamplePin{
		InstallationID: installationID, Address: address, TargetID: evidenceTargetID, ComponentID: componentID,
	})
	if err != nil {
		return nil, err
	}
	return ordinaryStatusObserver{client: client}, nil
}

func ordinaryStatusPin(query assignmentcontroller.OrdinaryStatusQuery) rolloutbridge.OrdinarySamplePin {
	return rolloutbridge.OrdinarySamplePin{InstallationID: query.InstallationID, Address: query.Scope.Address,
		TargetID: query.TargetID, ComponentID: query.ComponentID}
}

func (o ordinaryStatusObserver) BeginOrdinary(ctx context.Context, query assignmentcontroller.OrdinaryStatusQuery) (assignmentcontroller.OrdinaryStatusWindow, error) {
	window, err := o.client.Begin(ctx, ordinaryStatusPin(query), query.Scope)
	if err != nil {
		return assignmentcontroller.OrdinaryStatusWindow{}, err
	}
	return assignmentcontroller.OrdinaryStatusWindow{OrdinaryStatusQuery: query, ID: window.ID,
		NotBefore: window.NotBefore, ExpiresAt: window.ExpiresAt}, nil
}

func (o ordinaryStatusObserver) FinishOrdinary(ctx context.Context, query assignmentcontroller.OrdinaryStatusQuery,
	windowID string, observedAt time.Time,
) (assignmentcontroller.OrdinaryStatusReceipt, error) {
	receipt, err := o.client.Finish(ctx, ordinaryStatusPin(query), query.Scope, windowID, observedAt)
	if err != nil {
		return assignmentcontroller.OrdinaryStatusReceipt{}, err
	}
	return assignmentcontroller.OrdinaryStatusReceipt{OrdinaryStatusQuery: query, ObservedAt: receipt.Selection.ObservedAt,
		SnapshotID: receipt.SnapshotID, InstanceIDs: receipt.Selection.InstanceIDs}, nil
}
