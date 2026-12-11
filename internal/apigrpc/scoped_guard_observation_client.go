// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ObservationGuardClient is the installed Guard's private lifecycle transport.
// Its credential provider supplies the original Guard bearer for each call.
type ObservationGuardClient struct {
	begin, claim, seal *ownerhttp.Client
	slot               string
	credential         func(context.Context) (string, error)
	timeout            time.Duration
}

// NewObservationGuardClient pins the private API endpoint, its exact TLS peer
// and the installed Guard's slot and mTLS credential.
func NewObservationGuardClient(config ObservationOwnerClientConfig) (*ObservationGuardClient, error) {
	if !jwsv1.ValidID(config.Slot) || config.Credential == nil {
		return nil, ownerhttp.ErrInvalidConfig
	}
	pinned := config.Owner
	pinned.RequireHTTP2 = true
	pinned.Path = ObservationBeginPath
	pinned.RequestLimit = maxObservationGuardBeginPacket
	pinned.ResponseLimit = maxObservationGuardOpeningsReply
	begin, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	pinned.Path = ObservationSealPath
	pinned.RequestLimit = maxObservationPacket
	pinned.ResponseLimit = observationOwnerResponseLimit
	seal, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	pinned.Path = ObservationGuardPodClaimPath
	claim, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	return &ObservationGuardClient{begin: begin, claim: claim, seal: seal, slot: config.Slot, credential: config.Credential, timeout: pinned.Timeout}, nil
}

// Begin presents the signed workload operation without a workload credential.
func (c *ObservationGuardClient) Begin(ctx context.Context, proof string) (workloadobservation.GuardOpenings, error) {
	if c == nil || c.begin == nil || ctx == nil || !validGuardObservationProof(proof) {
		return workloadobservation.GuardOpenings{}, ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	raw, code, err := c.post(ctx, c.begin, observationBeginRequest{Slot: c.slot, Proof: proof}, maxObservationGuardBeginPacket)
	if err != nil {
		return workloadobservation.GuardOpenings{}, err
	}
	if !guardObservationContextLive(ctx) {
		return workloadobservation.GuardOpenings{}, ownerhttp.ErrUnavailable
	}
	if err := guardObservationStatus(code); err != nil {
		return workloadobservation.GuardOpenings{}, err
	}
	var opened workloadobservation.GuardOpenings
	if !decodeObservationPacket(raw, &opened) || !validGuardOpenings(opened) {
		return workloadobservation.GuardOpenings{}, ownerhttp.ErrInvalidResponse
	}
	if !guardObservationContextLive(ctx) {
		return workloadobservation.GuardOpenings{}, ownerhttp.ErrUnavailable
	}
	return opened, nil
}

// Claim reserves the Guard's Pod read after its signed Projection predecessor.
func (c *ObservationGuardClient) Claim(ctx context.Context, opening string, step uint16, selector string,
	predecessors []workloadobservation.ObservationOutcome,
) (string, error) {
	if c == nil || c.claim == nil || ctx == nil {
		return "", ownerhttp.ErrInvalidRequest
	}
	input := ObservationClaimRequest{Slot: c.slot, Opening: opening, Step: step, Selector: selector, Predecessors: predecessors}
	if !validGuardPodClaim(input) {
		return "", ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	raw, code, err := c.post(ctx, c.claim, input, maxObservationPacket)
	if err != nil {
		return "", err
	}
	if !guardObservationContextLive(ctx) {
		return "", ownerhttp.ErrUnavailable
	}
	if err := guardObservationStatus(code); err != nil {
		return "", err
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

// Seal returns false with no error when the installed API reports a checked
// denial, and ErrObservationGuardConflict when it reports a known replay.
func (c *ObservationGuardClient) Seal(ctx context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
	if c == nil || c.seal == nil || ctx == nil || !validGuardObservationHandle(handle) || !validGuardObservationOutcomes(outcomes) {
		return false, ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	raw, code, err := c.post(ctx, c.seal, observationSealRequest{Slot: c.slot, CloseHandle: handle, Outcomes: outcomes}, maxObservationPacket)
	if err != nil {
		return false, err
	}
	if !guardObservationContextLive(ctx) {
		return false, ownerhttp.ErrUnavailable
	}
	if code == http.StatusForbidden {
		return false, nil
	}
	if err := guardObservationStatus(code); err != nil {
		return false, err
	}
	var reply observationSealReply
	if !decodeObservationPacket(raw, &reply) || !reply.Confirmed {
		return false, ownerhttp.ErrInvalidResponse
	}
	if !guardObservationContextLive(ctx) {
		return false, ownerhttp.ErrUnavailable
	}
	return true, nil
}

func (c *ObservationGuardClient) post(ctx context.Context, transport *ownerhttp.Client, input any, limit int) ([]byte, int, error) {
	payload, err := json.Marshal(input)
	if err != nil || len(payload) > limit {
		return nil, 0, ownerhttp.ErrInvalidRequest
	}
	if !guardObservationContextLive(ctx) {
		return nil, 0, ownerhttp.ErrUnavailable
	}
	bearer, err := c.credential(ctx)
	if err != nil || !guardObservationContextLive(ctx) {
		return nil, 0, ownerhttp.ErrUnavailable
	}
	return transport.PostAuthorizedStatus(ctx, payload, bearer)
}

func guardObservationStatus(code int) error {
	switch code {
	case http.StatusOK:
		return nil
	case http.StatusForbidden:
		return ErrObservationGuardDenied
	case http.StatusConflict:
		return ErrObservationGuardConflict
	default:
		return ownerhttp.ErrUnavailable
	}
}
