// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ObservationMetadataClient reserves one signed step using its installed
// role-only mTLS certificate on the private API.
type ObservationMetadataClient struct {
	claim   *ownerhttp.Client
	slot    string
	timeout time.Duration
}

func NewObservationPlanClient(owner ownerhttp.Config, slot string) (*ObservationMetadataClient, error) {
	return newObservationMetadataClient(owner, slot, ObservationPlanClaimPath)
}

func NewObservationProfileClient(owner ownerhttp.Config, slot string) (*ObservationMetadataClient, error) {
	return newObservationMetadataClient(owner, slot, ObservationProfileClaimPath)
}

// NewProjectionMetadataPlanClaimClient uses only the installed Plan mTLS role
// on the Projection metadata owner-claim path.
func NewProjectionMetadataPlanClaimClient(owner ownerhttp.Config, slot string) (*ObservationMetadataClient, error) {
	return newObservationMetadataClient(owner, slot, ProjectionMetadataClaimPath)
}

func newObservationMetadataClient(owner ownerhttp.Config, slot, path string) (*ObservationMetadataClient, error) {
	if !jwsv1.ValidID(slot) {
		return nil, ownerhttp.ErrInvalidConfig
	}
	owner.Path = path
	owner.RequireHTTP2 = true
	owner.RequestLimit = observationOwnerRequestLimit
	owner.ResponseLimit = observationOwnerResponseLimit
	claim, err := ownerhttp.New(owner)
	if err != nil {
		return nil, err
	}
	return &ObservationMetadataClient{claim: claim, slot: slot, timeout: owner.Timeout}, nil
}

func (c *ObservationMetadataClient) Claim(ctx context.Context, opening string, step uint16, selector string,
	predecessors []workloadobservation.ObservationOutcome) (string, error) {
	if c == nil || c.claim == nil || ctx == nil {
		return "", ownerhttp.ErrInvalidRequest
	}
	request := ObservationClaimRequest{Slot: c.slot, Opening: opening, Step: step, Selector: selector, Predecessors: predecessors}
	if !validMetadataClaim(request) {
		return "", ownerhttp.ErrInvalidRequest
	}
	payload, err := json.Marshal(request)
	if err != nil || len(payload) > observationOwnerRequestLimit {
		return "", ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	raw, err := c.claim.Post(ctx, payload)
	if err != nil || !guardObservationContextLive(ctx) {
		return "", ownerhttp.ErrUnavailable
	}
	var reply ObservationClaimReply
	if !decodeObservationPacket(raw, &reply) || reply.Reservation == "" {
		return "", ownerhttp.ErrInvalidResponse
	}
	if !guardObservationContextLive(ctx) {
		return "", ownerhttp.ErrUnavailable
	}
	return reply.Reservation, nil
}
