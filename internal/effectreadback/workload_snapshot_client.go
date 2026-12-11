// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// ErrWorkloadSnapshotPending means a trusted reader could not confirm a
// snapshot at the requested point. Malformed replies and transport errors
// remain separate from a valid pending response.
var ErrWorkloadSnapshotPending = errors.New("runtime snapshot not yet confirmed")

// WorkloadSnapshotClient preserves the runtime owner's complete evidence.
// Status consumers use Client, which intentionally projects fewer fields.
type WorkloadSnapshotClient struct {
	installation string
	target       store.FenceTarget
	owner        *ownerhttp.Client
}

func NewWorkloadSnapshotClient(installation, targetID string, config ownerhttp.Config) (*WorkloadSnapshotClient, error) {
	if !wireIDPattern.MatchString(installation) || !referencePattern.MatchString(targetID) ||
		config.Timeout <= 0 || config.Timeout > 3*time.Second {
		return nil, errOwnerConfig
	}
	config.Path = "/v1/readback"
	config.MinTLSVersion = tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxOwnerBodyBytes, maxOwnerBodyBytes
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &WorkloadSnapshotClient{installation: installation, target: store.FenceTarget{Kind: "workloads", TargetID: targetID}, owner: owner}, nil
}

// ReadWorkloadSnapshot selects a point on one independently authenticated
// runtime owner. A confirmed response still needs a physical slot observation.
func (c *WorkloadSnapshotClient) ReadWorkloadSnapshot(ctx context.Context, query WorkloadSnapshotQuery) (*WorkloadSnapshot, error) {
	if query.InstallationID != c.installation || query.TargetID != c.target.TargetID || !validSnapshotTime(query.ObservedAt) {
		return nil, errMalformedEvidence
	}
	selection, err := CanonicalWorkloadSelection(query.WorkloadSelection)
	if err != nil {
		return nil, err
	}
	scope, err := newWireScope(selection.InstallationID, selection.Scope)
	if err != nil {
		return nil, err
	}
	item := wireItem{ItemID: "runtime", Target: c.target, Kind: statusevidence.KindInstances,
		Selector: instanceSelector{ComponentID: selection.ComponentID, InstanceIDs: selection.InstanceIDs, ObservedAt: timestamp{query.ObservedAt}}}
	packet := wireRequest{Version: 1, RequestID: uuid.NewString(), Scope: scope, Items: []wireItem{item}}
	payload, err := json.Marshal(packet)
	if err != nil {
		return nil, errMalformedEvidence
	}
	raw, err := c.owner.Post(ctx, payload)
	if err != nil {
		return nil, errOwnerUnavailable
	}
	reply, err := decodeResponse(raw, packet)
	if err != nil {
		return nil, err
	}
	result := reply.Results[0]
	if result.ItemID != item.ItemID || result.Target != item.Target || result.Kind != item.Kind {
		return nil, errMalformedEvidence
	}
	if result.Result == statusevidence.MissingOrMismatch && result.Value == nil {
		return nil, nil
	}
	if result.Result == statusevidence.Unavailable && result.Value == nil {
		return nil, ErrWorkloadSnapshotPending
	}
	value := result.Value
	if result.Result != statusevidence.Confirmed || value == nil || value.ValidFrom == nil || value.ValidThrough == nil ||
		query.ObservedAt.Before(value.ValidFrom.Time) || query.ObservedAt.After(value.ValidThrough.Time) ||
		value.ReadAt.Before(value.MeasuredAt.Time) || value.ReadAt.After(time.Now().Add(statusevidence.MaxFutureSkew)) {
		return nil, errMalformedEvidence
	}
	snapshot, err := CanonicalWorkloadSnapshot(WorkloadSnapshot{
		WorkloadSelection: selection, SnapshotID: value.SnapshotID, MeasuredAt: value.MeasuredAt.Time,
		ValidFrom: value.ValidFrom.Time, ValidThrough: value.ValidThrough.Time, Data: value.Data,
	})
	if err != nil {
		return nil, err
	}
	return &snapshot, nil
}
