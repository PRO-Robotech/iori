// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const workloadSuspensionKind = "workload_suspension"

type WorkloadSuspensionQuery struct {
	InstallationID string
	Scope          statusevidence.Scope
	Target         store.FenceTarget
	ComponentID    string
}

type WorkloadSuspensionReader func(context.Context, WorkloadSuspensionQuery) (time.Time, error)

type workloadSuspensionSelector struct {
	ComponentID string `json:"componentId"`
}

type workloadSuspensionData struct {
	Drained bool `json:"drained"`
}

func (o *workloadOwner) readSuspension(ctx context.Context, query WorkloadSuspensionQuery) *wireValue {
	if o.suspension == nil || o.profileLimit.Acquire(ctx, 1) != nil {
		return nil
	}
	defer o.profileLimit.Release(1)
	measured, err := o.suspension(ctx, query)
	readAt := time.Now().UTC()
	if err != nil || !validSnapshotTime(measured) || measured.After(readAt) || ctx.Err() != nil {
		return nil
	}
	data, err := json.Marshal(workloadSuspensionData{Drained: true})
	if err != nil {
		return nil
	}
	return &wireValue{SnapshotID: uuid.NewString(), MeasuredAt: timestamp{measured}, ReadAt: timestamp{readAt}, Data: data}
}

// ReadWorkloadSuspension requests a new independent measurement, never an
// inference from an empty result in the ordinary ready-instances protocol.
func (c *WorkloadSnapshotClient) ReadWorkloadSuspension(ctx context.Context, query WorkloadSuspensionQuery) (time.Time, error) {
	if c == nil || query.InstallationID != c.installation || query.Target != c.target || !componentIDPattern.MatchString(query.ComponentID) {
		return time.Time{}, errMalformedEvidence
	}
	scope, err := newWireScope(query.InstallationID, query.Scope)
	if err != nil {
		return time.Time{}, err
	}
	item := wireItem{ItemID: "suspension", Target: c.target, Kind: workloadSuspensionKind,
		Selector: workloadSuspensionSelector{ComponentID: query.ComponentID}}
	packet := wireRequest{Version: 1, RequestID: uuid.NewString(), Scope: scope, Items: []wireItem{item}}
	payload, err := json.Marshal(packet)
	if err != nil {
		return time.Time{}, errMalformedEvidence
	}
	started := time.Now()
	raw, err := c.owner.Post(ctx, payload)
	if err != nil {
		return time.Time{}, errOwnerUnavailable
	}
	reply, err := decodeResponse(raw, packet)
	if err != nil {
		return time.Time{}, err
	}
	result := reply.Results[0]
	if result.ItemID != item.ItemID || result.Kind != item.Kind || result.Target != item.Target {
		return time.Time{}, errMalformedEvidence
	}
	if result.Result == statusevidence.Unavailable && result.Value == nil {
		return time.Time{}, ErrWorkloadSnapshotPending
	}
	value := result.Value
	var data workloadSuspensionData
	if result.Result != statusevidence.Confirmed || value == nil || !wireIDPattern.MatchString(value.SnapshotID) ||
		value.MeasuredAt.Before(started.Add(-statusevidence.MaxFutureSkew)) || value.ReadAt.Before(value.MeasuredAt.Time) ||
		value.ReadAt.After(time.Now().Add(statusevidence.MaxFutureSkew)) || value.ValidFrom != nil || value.ValidThrough != nil ||
		decodeObject(value.Data, &data) != nil || !data.Drained || ctx.Err() != nil {
		return time.Time{}, errMalformedEvidence
	}
	return value.MeasuredAt.Time, nil
}
