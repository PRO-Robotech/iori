// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprojection

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type ClientConfig struct {
	Scope     ScopeConfig
	Transport ownerhttp.Config
}

type Client struct {
	scope     scope
	transport *ownerhttp.Client
}

// Readback binds the native projection pair to the Projection outcome and
// the verified phase evidence that the Guard includes when sealing the graph.
type Readback struct {
	Projection workloadfederation.WorkloadProjection
	Outcome    workloadobservation.ObservationOutcome
	Witnesses  []workloadobservation.ObservationOutcome
}

func NewClient(config ClientConfig) (*Client, error) {
	scope, err := installScope(config.Scope)
	if err != nil || (config.Transport.Path != "" && config.Transport.Path != Path) ||
		config.Transport.Timeout <= 0 || config.Transport.Timeout > vaultkv.MaxOperationTime {
		return nil, ErrConfig
	}
	config.Transport.Path = Path
	config.Transport.RequireHTTP2 = true
	config.Transport.RequestLimit, config.Transport.ResponseLimit = maxRequestBytes, maxResponseBytes
	pinned, err := ownerhttp.New(config.Transport)
	if err != nil {
		return nil, err
	}
	return &Client{scope: scope, transport: pinned}, nil
}

// Read sends the signed original operation, exact addressed openings and
// direct predecessors. A verified negative response returns nil. An
// unavailable or invalid response returns an error.
func (c *Client) Read(ctx context.Context, proof string, opens Openings, target workloadobservation.ObservationTarget,
	predecessors []workloadobservation.ObservationOutcome,
) (*Readback, error) {
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	now := time.Now()
	metadata, err := c.scope.Proofs.VerifySignedMetadata(now, proof)
	if err != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	selector, err := workloadobservation.GuardSelectorDigest(c.scope.Layout.Projection, c.scope.owner, target, guardRead(metadata))
	if err != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	packet := request{Version: packetVersion, Proof: proof, Selector: selector, Openings: opens, Predecessors: slices.Clone(predecessors)}
	verified, err := c.scope.verify(now, packet)
	if err != nil || verified.opening.Target() != target {
		return nil, ownerhttp.ErrInvalidRequest
	}
	payload, err := canonical(packet)
	if err != nil || len(payload) > maxRequestBytes {
		return nil, ownerhttp.ErrInvalidRequest
	}
	ctx, finish := context.WithDeadline(ctx, verified.opening.Deadline())
	defer finish()
	raw, code, err := c.transport.PostStatus(ctx, payload)
	if err != nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	if code == http.StatusPreconditionFailed {
		return nil, nil
	}
	if code != http.StatusOK {
		return nil, ownerhttp.ErrUnavailable
	}
	var reply response
	if !jwsv1.DecodeCanonical(raw, &reply) {
		return nil, ownerhttp.ErrInvalidResponse
	}
	outcome, err := verified.checkResponse(time.Now(), reply, packet.Predecessors)
	if ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	if err != nil {
		return nil, ownerhttp.ErrInvalidResponse
	}
	if reply.Result.Decision == decisionDenied {
		return nil, nil
	}
	return &Readback{Projection: *reply.Result.Projection, Outcome: outcome, Witnesses: reply.Result.Witnesses}, nil
}
