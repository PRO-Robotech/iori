// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	retirementRuntimePath = "/v1/confirm-retired-runtime"
	retirementClockSkew   = 5 * time.Second
)

// WorkloadRetirementRuntimeClient reads the independent runtime authority. A
// confirmation covers every former container of the pinned slot, including on
// lost nodes, by verified termination or authoritative node teardown.
type WorkloadRetirementRuntimeClient struct{ owner *ownerhttp.Client }

func NewWorkloadRetirementRuntimeClient(config ownerhttp.Config) (*WorkloadRetirementRuntimeClient, error) {
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if config.Timeout > 3*time.Second {
		return nil, errOwnerConfig
	}
	config.Path = retirementRuntimePath
	config.RequestLimit, config.ResponseLimit = 8<<10, 8<<10
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &WorkloadRetirementRuntimeClient{owner: owner}, nil
}

type retirementRuntimeRequest struct {
	Version   int                         `json:"version"`
	RequestID string                      `json:"requestId"`
	Scope     wireScope                   `json:"scope"`
	Target    store.FenceTarget           `json:"target"`
	Selector  retiredWorkloadSelector     `json:"selector"`
	Slot      retiredWorkloadSlotIdentity `json:"slot"`
	CommandID string                      `json:"commandId"`
}

type retirementRuntimeProof struct {
	Request    retirementRuntimeRequest `json:"request"`
	Result     string                   `json:"result"`
	MeasuredAt timestamp                `json:"measuredAt"`
	ReadAt     timestamp                `json:"readAt"`
}

func (c *WorkloadRetirementRuntimeClient) confirm(ctx context.Context, request retirementRuntimeRequest) (retirementRuntimeProof, error) {
	if c == nil || c.owner == nil || !referencePattern.MatchString(request.CommandID) {
		return retirementRuntimeProof{}, errOwnerConfig
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return retirementRuntimeProof{}, errOwnerUnavailable
	}
	request.Version, request.RequestID = 1, id.String()
	body, err := json.Marshal(request)
	if err != nil {
		return retirementRuntimeProof{}, errMalformedEvidence
	}
	started := time.Now()
	raw, err := c.owner.Post(ctx, body)
	completed := time.Now()
	if err != nil || ctx.Err() != nil {
		return retirementRuntimeProof{}, errOwnerUnavailable
	}
	var proof retirementRuntimeProof
	if decodeObject(raw, &proof) != nil || proof.Request != request || proof.Result != statusevidence.Confirmed ||
		proof.MeasuredAt.Before(started.Add(-retirementClockSkew)) || proof.ReadAt.Before(proof.MeasuredAt.Time) ||
		proof.ReadAt.After(completed.Add(retirementClockSkew)) {
		return retirementRuntimeProof{}, errOwnerUnavailable
	}
	return proof, nil
}
