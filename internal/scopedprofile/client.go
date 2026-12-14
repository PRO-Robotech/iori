// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprofile

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type ClientConfig struct {
	Transport ownerhttp.Config
	Key       workloadfence.Key
	Layout    workloadobservation.ProfileOpeningLayout
	OwnerURI  string
	Proofs    *workloadgrant.Verifier
	Openings  *workloadobservation.ObservationOpeningVerifier
}

type Client struct {
	transport *ownerhttp.Client
	scope     profileScope
}

// NewClient pins the Profile transport and the exact observation graph.
func NewClient(config ClientConfig) (*Client, error) {
	scope, err := newProfileScope(config.Key, config.Layout, config.OwnerURI, config.Proofs, config.Openings)
	if err != nil || (config.Transport.Path != "" && config.Transport.Path != Path) ||
		config.Transport.Timeout <= 0 || config.Transport.Timeout > vaultkv.MaxOperationTime {
		return nil, ErrConfig
	}
	config.Transport.Path = Path
	config.Transport.RequestLimit, config.Transport.ResponseLimit = maxRequestBytes, maxResponseBytes
	transport, err := ownerhttp.New(config.Transport)
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, scope: scope}, nil
}

// Read returns the verified physical identity decision and its signed outcome.
// A false Matches on a successful read is an authenticated negative decision.
func (c *Client) Read(ctx context.Context, compact string, openings workloadobservation.ProfileOpeningSet,
	after workloadobservation.ObservationOutcome,
) (Result, workloadobservation.ObservationOutcome, error) {
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	packet := request{Version: packetVersion, Proof: compact, Openings: openings, ClosingEffect: after}
	verified, err := c.scope.verify(time.Now(), packet)
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidRequest
	}
	payload, err := encodePacket(packet)
	if err != nil || len(payload) > maxRequestBytes {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidRequest
	}
	ctx, stop := context.WithDeadline(ctx, verified.openings.Profile.Deadline())
	defer stop()
	raw, err := c.transport.Post(ctx, payload)
	if err != nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	var reply response
	if !jwsv1.DecodeCanonical(raw, &reply) {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidResponse
	}
	outcome, err := verified.checkResponse(time.Now(), after, reply)
	if ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidResponse
	}
	return reply.Result, outcome, nil
}
