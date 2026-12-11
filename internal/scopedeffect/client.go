// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedeffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type ClientConfig struct {
	Transport ownerhttp.Config
	Key       workloadfence.Key
	OwnerURI  string
	Openings  *workloadobservation.ObservationOpeningVerifier
}

type Client struct {
	transport *ownerhttp.Client
	key       workloadfence.Key
	owner     workloadobservation.ReceiptOwner
	openings  *workloadobservation.ObservationOpeningVerifier
}

// NewClient pins both the HTTPS peer and the signer of its physical results.
func NewClient(config ClientConfig) (*Client, error) {
	if !validOwnerKey(config.Key) || !ownerhttp.ValidPeerURI(config.OwnerURI) || config.Openings == nil ||
		(config.Transport.Path != "" && config.Transport.Path != Path) ||
		config.Transport.Timeout <= 0 || config.Transport.Timeout > vaultkv.MaxOperationTime {
		return nil, ErrConfig
	}
	config.Transport.Path = Path
	config.Transport.RequestLimit = maxRequestBytes
	config.Transport.ResponseLimit = 32 << 10
	transport, err := ownerhttp.New(config.Transport)
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, key: config.Key,
		owner:    workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: config.OwnerURI},
		openings: config.Openings}, nil
}

// Read verifies the installed opening before sending it and checks the
// returned receipt over the complete decoded physical metadata.
func (c *Client) Read(ctx context.Context, signedOpening string, target workloadobservation.ObservationTarget,
	step uint16, predecessors []workloadobservation.ObservationOutcome,
) (Result, workloadobservation.ObservationOutcome, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	selection, err := SelectionFor(c.key, target)
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, err
	}
	digest, err := selection.Digest()
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, err
	}
	opening, err := c.openings.Verify(time.Now(), signedOpening, c.owner, step, digest)
	if err != nil || opening.Target() != target || opening.VerifyPredecessors(time.Now(), predecessors) != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, workloadobservation.ErrObservationOpening
	}
	payload, err := (Request{Version: Version, Opening: signedOpening, Step: step,
		SelectorDigest: digest, Predecessors: predecessors}).Encode()
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, err
	}
	ctx, stop := context.WithDeadline(ctx, opening.Deadline())
	defer stop()
	raw, err := c.transport.Post(ctx, payload)
	if err != nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	response, outcome, err := DecodeResponse(raw, selection)
	now := time.Now()
	if err != nil || opening.VerifyOutcome(now, outcome) != nil ||
		opening.VerifyClaim(now, predecessors, outcome.Claim) != nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidResponse
	}
	return response.Result, outcome, nil
}
