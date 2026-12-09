// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedprojection"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ErrObservationProjectionDenied is a checked current rejection by the
// installed private authority. Transport errors and missing CAS remain
// unavailable.
var ErrObservationProjectionDenied = errors.New("scoped Projection authorization denied")

type ObservationProjectionClient struct {
	claim, confirm *ownerhttp.Client
	openings       *workloadobservation.ObservationOpeningVerifier
	owner          workloadobservation.ReceiptOwner
	slot           string
	credential     func(context.Context) (string, error)
	timeout        time.Duration
}

var _ scopedprojection.ClaimClient = (*ObservationProjectionClient)(nil)
var _ vaultprojection.ScopedWorkloadAuthority = (*ObservationProjectionClient)(nil)

// NewObservationProjectionClient installs one independently enrolled
// Projection coordinator connection, used for both Claim and native admission.
func NewObservationProjectionClient(config ObservationOwnerClientConfig,
	openings *workloadobservation.ObservationOpeningVerifier, ownerURI string,
) (*ObservationProjectionClient, error) {
	if !jwsv1.ValidID(config.Slot) || config.Credential == nil || openings == nil || !ownerhttp.ValidPeerURI(ownerURI) {
		return nil, ownerhttp.ErrInvalidConfig
	}
	pinned := config.Owner
	pinned.RequireHTTP2 = true
	pinned.RequestLimit, pinned.ResponseLimit = observationOwnerRequestLimit, observationOwnerResponseLimit
	pinned.Path = ObservationProjectionClaimPath
	claim, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	pinned.Path = ObservationProjectionConfirmPath
	confirm, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	return &ObservationProjectionClient{claim: claim, confirm: confirm, openings: openings,
		owner: projectionReceiptOwner(ownerURI), slot: config.Slot, credential: config.Credential, timeout: pinned.Timeout}, nil
}

func (c *ObservationProjectionClient) Claim(ctx context.Context, compact string, step uint16, selector string,
	predecessors []workloadobservation.ObservationOutcome,
) (string, error) {
	if c == nil || c.claim == nil || ctx == nil || len(predecessors) != 1 || !validObservationOwnerRequest(compact, step, selector) {
		return "", ownerhttp.ErrInvalidRequest
	}
	now := time.Now()
	opening, err := c.openings.Verify(now, compact, c.owner, step, selector)
	if err != nil || opening.VerifyPredecessors(now, predecessors) != nil {
		return "", ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	raw, err := c.post(ctx, c.claim, ObservationClaimRequest{Slot: c.slot, Opening: compact, Step: step,
		Selector: selector, Predecessors: predecessors})
	if err != nil {
		return "", err
	}
	var reply ObservationClaimReply
	if !decodeObservationPacket(raw, &reply) {
		return "", ownerhttp.ErrInvalidResponse
	}
	now = time.Now()
	reserved, err := c.openings.VerifyReservation(now, reply.Reservation, opening)
	if err != nil || opening.VerifyClaim(now, predecessors, reserved.Claim) != nil {
		return "", ownerhttp.ErrInvalidResponse
	}
	if !guardObservationContextLive(ctx) {
		return "", ownerhttp.ErrUnavailable
	}
	return reply.Reservation, nil
}

// AuthorizeScopedWorkloadProjection runs inside the verified Projection
// handler. Its private permit exists only after a successful authorized Claim.
// The opening check re-verifies that exact reservation instead of using an
// ambient or cached credential. The late phase always calls the installed
// authority again under a freshly read Projection bearer.
func (c *ObservationProjectionClient) AuthorizeScopedWorkloadProjection(ctx context.Context,
	phase vaultprojection.ScopedWorkloadPhase, opening workloadobservation.VerifiedObservationOpening,
) (bool, error) {
	if c == nil || c.confirm == nil || ctx == nil {
		return false, ownerhttp.ErrInvalidRequest
	}
	permit, ok := scopedprojection.ProjectionPermitFromContext(ctx)
	if !ok || opening.Owner() != c.owner || opening.SelectorDigest() != permit.Selector {
		return false, ownerhttp.ErrInvalidRequest
	}
	now := time.Now()
	verified, err := c.openings.Verify(now, permit.Opening, c.owner, permit.Step, permit.Selector)
	if err != nil || !opening.SameWindow(verified) {
		return false, ownerhttp.ErrInvalidRequest
	}
	if _, err := c.openings.VerifyReservation(now, permit.Reservation, opening); err != nil {
		return false, ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if !guardObservationContextLive(ctx) {
		return false, ownerhttp.ErrUnavailable
	}
	switch phase {
	case vaultprojection.ScopedWorkloadBeforeACL:
		return true, nil
	case vaultprojection.ScopedWorkloadAfterACL:
		raw, err := c.post(ctx, c.confirm, ObservationConfirmRequest{Slot: c.slot, Opening: permit.Opening,
			Step: permit.Step, Selector: permit.Selector, Reservation: permit.Reservation})
		if err == ErrObservationProjectionDenied {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		var reply observationProjectionConfirmReply
		if !decodeObservationPacket(raw, &reply) || !reply.Confirmed {
			return false, ownerhttp.ErrInvalidResponse
		}
		if !guardObservationContextLive(ctx) {
			return false, ownerhttp.ErrUnavailable
		}
		return true, nil
	default:
		return false, ownerhttp.ErrInvalidRequest
	}
}

func (c *ObservationProjectionClient) post(ctx context.Context, transport *ownerhttp.Client, input any) ([]byte, error) {
	payload, err := json.Marshal(input)
	if err != nil || len(payload) > observationOwnerRequestLimit {
		return nil, ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	bearer, err := c.credential(ctx)
	if err != nil || !guardObservationContextLive(ctx) {
		return nil, ownerhttp.ErrUnavailable
	}
	raw, code, err := transport.PostAuthorizedStatus(ctx, payload, bearer)
	if err != nil || !guardObservationContextLive(ctx) {
		return nil, ownerhttp.ErrUnavailable
	}
	switch code {
	case http.StatusOK:
		return raw, nil
	case http.StatusForbidden:
		return nil, ErrObservationProjectionDenied
	default:
		return nil, ownerhttp.ErrUnavailable
	}
}
