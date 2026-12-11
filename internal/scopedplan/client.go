// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type ClientConfig struct {
	Transport ownerhttp.Config
	Key       workloadfence.Key
	Layout    workloadobservation.PlanOpeningLayout
	OwnerURI  string
	Proofs    *workloadgrant.Verifier
	Openings  *workloadobservation.ObservationOpeningVerifier
}

type Client struct {
	transport          *ownerhttp.Client
	scope              planScope
	projectionMetadata *projectionMetadataPlanScope
}

// Readback carries the approved Plan and the exact ordered owner outcomes.
// It is evidence for the caller's closing checks and carries no Vault authority.
type Readback struct {
	Plan     *effectreadback.WorkloadPlan
	Outcomes []workloadobservation.ObservationOutcome
}

// NewClient pins the Plan transport and the exact installed observation
// bracket independently.
func NewClient(config ClientConfig) (*Client, error) {
	scope, err := newPlanScope(config.Key, config.Layout, config.OwnerURI, config.Proofs, config.Openings)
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

// Read sends the original signed proof and only the three Plan openings.
// A nil readback with nil error is an authenticated absence or mismatch.
func (c *Client) Read(ctx context.Context, compact string, openings workloadobservation.PlanOpeningSet) (*Readback, error) {
	if c == nil || c.projectionMetadata != nil || ctx == nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	packet := request{Version: packetVersion, Proof: compact, Openings: openings}
	verified, err := c.scope.verify(time.Now(), packet)
	if err != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	return c.postReadback(ctx, packet, verified, maxRequestBytes)
}

func (c *Client) postReadback(ctx context.Context, packet any, verified planRead, limit int) (*Readback, error) {
	payload, err := json.Marshal(packet)
	if err != nil || len(payload) > limit {
		return nil, ownerhttp.ErrInvalidRequest
	}
	ctx, stop := context.WithDeadline(ctx, verified.openings.Material.Deadline())
	defer stop()
	raw, err := c.transport.Post(ctx, payload)
	if err != nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	var reply response
	if !decodePacket(raw, &reply) {
		return nil, ownerhttp.ErrInvalidResponse
	}
	readback, err := checkedReadback(time.Now(), verified, reply)
	if ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	return readback, err
}

func checkedReadback(now time.Time, verified planRead, reply response) (*Readback, error) {
	if reply.Version != verified.version || !now.Before(verified.openings.Material.Deadline()) {
		return nil, ownerhttp.ErrInvalidResponse
	}
	if reply.Status == missingOrMismatch && reply.Snapshot == nil && reply.Evidence == nil {
		return nil, nil
	}
	if reply.Status != confirmed || reply.Snapshot == nil || reply.Evidence == nil {
		return nil, ownerhttp.ErrInvalidResponse
	}
	plan, err := effectreadback.DecodeApprovedWorkloadPlanSnapshot(verified.selection, *reply.Snapshot)
	if err != nil || !verified.matchPlan(plan) {
		return nil, ownerhttp.ErrInvalidResponse
	}
	evidence := reply.Evidence
	before, err := checkFence(now, verified.openings.Before, verified.fence, evidence.Before)
	if err != nil || verified.checkClaim(now, verified.openings.Before, verified.predecessors, evidence.Before.Outcome.Claim) != nil {
		return nil, ownerhttp.ErrInvalidResponse
	}
	after, err := checkFence(now, verified.openings.After, verified.fence, evidence.After)
	if err != nil || before.InventoryDigest != after.InventoryDigest ||
		before.InventoryDigest != verified.inventory ||
		verified.checkClaim(now, verified.openings.After, []workloadobservation.ObservationOutcome{evidence.Material}, evidence.After.Outcome.Claim) != nil {
		return nil, ownerhttp.ErrInvalidResponse
	}
	digest, err := materialDigest(effectreadback.WorkloadPlanMaterialObservation{
		Selection: reply.Snapshot.Selection, SnapshotID: plan.SnapshotID, ReadAt: plan.ReadAt, Matches: true,
	})
	if err != nil || evidence.Material.ResultDigest != digest ||
		verified.openings.Material.VerifyOutcome(now, evidence.Material) != nil ||
		verified.checkClaim(now, verified.openings.Material, []workloadobservation.ObservationOutcome{evidence.Before.Outcome}, evidence.Material.Claim) != nil {
		return nil, ownerhttp.ErrInvalidResponse
	}
	return &Readback{Plan: plan, Outcomes: []workloadobservation.ObservationOutcome{
		evidence.Before.Outcome, evidence.Material, evidence.After.Outcome,
	}}, nil
}
