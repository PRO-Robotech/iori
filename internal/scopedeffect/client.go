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
	metadata  bool
}

// NewClient pins both the HTTPS peer and the signer of its physical results.
func NewClient(config ClientConfig) (*Client, error) {
	return newClient(config, Path)
}

// NewProjectionMetadataClient installs the Effect transport and opening trust
// used by the two Plan reads that bracket the Projection ACL observation.
func NewProjectionMetadataClient(config ClientConfig) (*Client, error) {
	if !matchesProjectionMetadataOwner(config.Openings, config.OwnerURI, nil) {
		return nil, ErrConfig
	}
	return newClient(config, ProjectionMetadataPath)
}

func newClient(config ClientConfig, path string) (*Client, error) {
	if !validOwnerKey(config.Key) || !ownerhttp.ValidPeerURI(config.OwnerURI) || config.Openings == nil ||
		(config.Transport.Path != "" && config.Transport.Path != path) ||
		config.Transport.Timeout <= 0 || config.Transport.Timeout > vaultkv.MaxOperationTime {
		return nil, ErrConfig
	}
	config.Transport.Path = path
	config.Transport.RequestLimit = maxRequestBytes
	config.Transport.ResponseLimit = 32 << 10
	transport, err := ownerhttp.New(config.Transport)
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, key: config.Key,
		owner:    workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: config.OwnerURI},
		openings: config.Openings, metadata: path == ProjectionMetadataPath}, nil
}

// ReadProjectionMetadata only uses an independently installed metadata client.
func (c *Client) ReadProjectionMetadata(ctx context.Context, signedOpening string, target workloadobservation.ObservationTarget,
	step uint16, predecessors []workloadobservation.ObservationOutcome,
) (Result, workloadobservation.ObservationOutcome, error) {
	if c == nil || !c.metadata {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	return c.read(ctx, signedOpening, target, step, predecessors)
}

// Read verifies the installed opening before sending it and checks the
// returned receipt over the complete decoded physical metadata.
func (c *Client) Read(ctx context.Context, signedOpening string, target workloadobservation.ObservationTarget,
	step uint16, predecessors []workloadobservation.ObservationOutcome,
) (Result, workloadobservation.ObservationOutcome, error) {
	if c == nil || c.metadata {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	return c.read(ctx, signedOpening, target, step, predecessors)
}

func (c *Client) read(ctx context.Context, signedOpening string, target workloadobservation.ObservationTarget,
	step uint16, predecessors []workloadobservation.ObservationOutcome,
) (Result, workloadobservation.ObservationOutcome, error) {
	if ctx == nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrUnavailable
	}
	selection, err := SelectionFor(c.key, target)
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, err
	}
	digest, err := selection.selectorDigest(c.metadata, step)
	if err != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, err
	}
	now := time.Now()
	opening, err := verifyOpening(c.openings, c.metadata, now, signedOpening, c.owner, step, digest)
	if err != nil || opening.Target() != target || opening.VerifyPredecessors(now, predecessors) != nil {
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
	now = time.Now()
	if err != nil || opening.VerifyOutcome(now, outcome) != nil ||
		opening.VerifyClaim(now, predecessors, outcome.Claim) != nil || ctx.Err() != nil {
		return Result{}, workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidResponse
	}
	return response.Result, outcome, nil
}
