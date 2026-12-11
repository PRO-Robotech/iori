// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type ProjectionMetadataLifecycleClientConfig struct {
	Transport     ownerhttp.Config
	Slot          string
	Identity      workloadobservation.ProjectionMetadataIdentity
	Openings      *workloadobservation.ObservationOpeningVerifier
	ReceiptSigner *workloadobservation.OwnerReceiptSigner
	Token         func(context.Context) (string, error)
}

// ProjectionMetadataLifecycleClient connects the separately enrolled stock
// Projection owner to the private lifecycle. The window and its challenge
// belong to one call of Begin.
type ProjectionMetadataLifecycleClient struct {
	begin, claim, advance, seal *ownerhttp.Client
	identity                    workloadobservation.ProjectionMetadataIdentity
	openings                    *workloadobservation.ObservationOpeningVerifier
	signer                      *workloadobservation.OwnerReceiptSigner
	slot                        string
	token                       func(context.Context) (string, error)
	timeout                     time.Duration
	certificateUntil            time.Time
}

var _ vaultprojection.ProjectionMetadataLifecycle = (*ProjectionMetadataLifecycleClient)(nil)

func NewProjectionMetadataLifecycleClient(config ProjectionMetadataLifecycleClientConfig) (*ProjectionMetadataLifecycleClient, error) {
	step := workloadobservation.ProjectionMetadataTransitionStep
	transport, identity := config.Transport, config.Identity
	if !config.Openings.MatchesProjectionMetadataReceiptSigner(step, config.ReceiptSigner) ||
		!jwsv1.ValidID(config.Slot) || !jwsv1.ValidID(identity.AccountID) || !jwsv1.ValidID(identity.ClientID) ||
		!workloaddelivery.ValidSubjectID(identity.SubjectID) || config.Token == nil || transport.Path != "" ||
		transport.PeerURI == identity.PeerURI || transport.Timeout <= 0 || transport.Timeout > vaultkv.MaxOperationTime ||
		len(transport.ClientCertificate.Certificate) == 0 {
		return nil, ownerhttp.ErrInvalidConfig
	}

	leaf, err := x509.ParseCertificate(transport.ClientCertificate.Certificate[0])
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, identity.PeerURI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != identity.PeerKeySHA256 {
		return nil, ownerhttp.ErrInvalidConfig
	}
	if key, ok := leaf.PublicKey.(ed25519.PublicKey); ok && config.Openings.UsesSigningKey(key) {
		return nil, ownerhttp.ErrInvalidConfig
	}
	transport.RequireHTTP2, transport.MinTLSVersion = true, tls.VersionTLS13
	transport.Path = ProjectionMetadataBeginPath
	transport.RequestLimit, transport.ResponseLimit = workloadobservation.MaxProjectionMetadataRequestBytes, maxProjectionMetadataOpenings
	begin, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	transport.Path = ProjectionMetadataClaimPath
	transport.RequestLimit, transport.ResponseLimit = observationOwnerRequestLimit, observationOwnerResponseLimit
	claim, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	transport.Path = ProjectionMetadataAdvancePath
	advance, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	transport.Path = ProjectionMetadataSealPath
	seal, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &ProjectionMetadataLifecycleClient{begin: begin, claim: claim, advance: advance, seal: seal, identity: identity,
		openings: config.Openings, signer: config.ReceiptSigner, slot: config.Slot, token: config.Token, timeout: transport.Timeout,
		certificateUntil: leaf.NotAfter}, nil
}

type projectionMetadataClientWindow struct {
	client        *ProjectionMetadataLifecycleClient
	request       ProjectionMetadataLifecycleRequest
	requestDigest string
	signed        workloadobservation.ProjectionMetadataOpenings
	verified      workloadobservation.VerifiedProjectionMetadataOpenings
}

func (c *ProjectionMetadataLifecycleClient) Begin(ctx context.Context,
	query workloadobservation.ProjectionMetadataQuery,
) (vaultprojection.ProjectionMetadataWindow, error) {
	if c == nil || c.begin == nil || ctx == nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	challenge, err := uuid.NewRandom()
	if err != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	digest, err := workloadobservation.ProjectionMetadataRequestDigest(c.identity, c.slot, challenge.String(), query)
	if err != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	request := ProjectionMetadataLifecycleRequest{Version: workloadobservation.ProjectionMetadataLifecycleVersion,
		Slot: c.slot, RequestID: challenge.String(), Query: query}
	deadline := time.Now().Add(c.timeout)
	if inherited, ok := ctx.Deadline(); ok && inherited.Before(deadline) {
		deadline = inherited
	}
	if c.certificateUntil.Before(deadline) {
		deadline = c.certificateUntil
	}
	deadline = deadline.UTC().Truncate(time.Millisecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	raw, err := c.post(ctx, c.begin, ProjectionMetadataBeginRequest{ProjectionMetadataLifecycleRequest: request, Deadline: deadline}, false)
	if err != nil {
		return nil, err
	}
	var absent projectionMetadataAbsentReply
	if decodeObservationPacket(raw, &absent) {
		if absent.Version != workloadobservation.ProjectionMetadataLifecycleVersion || absent.Status != projectionMetadataAbsent ||
			absent.RequestDigest != digest {
			return nil, ownerhttp.ErrInvalidResponse
		}
		if ctx.Err() != nil {
			return nil, ownerhttp.ErrUnavailable
		}
		return nil, workloadobservation.ErrProjectionMetadataAbsent
	}
	var signed workloadobservation.ProjectionMetadataOpenings
	if !decodeObservationPacket(raw, &signed) || !validProjectionMetadataOpenings(signed) {
		return nil, ownerhttp.ErrInvalidResponse
	}
	verified, err := c.openings.VerifyProjectionMetadataOpenings(time.Now(), signed, digest, workloadobservation.ProjectionMetadataProofDigest(digest))
	target := verified.Target()
	if err != nil || verified.Deadline().After(deadline) || ctx.Err() != nil || !matchesProjectionMetadataTarget(query, target) ||
		c.identity.SubjectID != "service_account:"+target.ControllerID {
		return nil, ownerhttp.ErrInvalidResponse
	}
	step, ok := verified.Step(workloadobservation.ProjectionMetadataTransitionStep)
	selector, err := workloadobservation.ProjectionMetadataACLSelector(target, digest)
	if err != nil || !ok || step.SelectorDigest() != selector {
		return nil, ownerhttp.ErrInvalidResponse
	}
	return &projectionMetadataClientWindow{client: c, request: request, requestDigest: digest, signed: signed, verified: verified}, nil
}

func matchesProjectionMetadataTarget(query workloadobservation.ProjectionMetadataQuery, target workloadobservation.ObservationTarget) bool {
	scope, ok := query.TargetScope()
	return ok && target.Scope == scope && target.ClusterID == query.Scope.ClusterID && target.ComponentID == query.Scope.ComponentID &&
		target.WorkloadTargetID == query.FenceTargetID && target.ProfileID == query.Scope.ProfileID && target.ProfileDigest == query.Scope.ProfileDigest
}

func (w *projectionMetadataClientWindow) Deadline() time.Time { return w.verified.Deadline() }

func (w *projectionMetadataClientWindow) Target() workloadobservation.ObservationTarget {
	return w.verified.Target()
}

func (w *projectionMetadataClientWindow) PlanOpenings() (string, workloadobservation.ProjectionMetadataOpenings) {
	signed := w.signed
	signed.Openings = slices.Clone(signed.Openings)
	return w.request.RequestID, signed
}

func (w *projectionMetadataClientWindow) ClaimACL(ctx context.Context, predecessor workloadobservation.ObservationOutcome) (vaultprojection.ProjectionMetadataACLClaim, error) {
	if ctx == nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithDeadline(ctx, w.Deadline())
	defer cancel()
	c := w.client
	step := workloadobservation.ProjectionMetadataTransitionStep
	opening, ok := w.verified.Step(step)
	predecessors := []workloadobservation.ObservationOutcome{predecessor}
	if !ok || opening.VerifyPredecessors(time.Now(), predecessors) != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	request := ObservationClaimRequest{Slot: c.slot, Step: step, Opening: w.signed.Openings[step-1],
		Selector: opening.SelectorDigest(), Predecessors: predecessors}
	raw, err := c.post(ctx, c.claim, request, false)
	if err != nil {
		return nil, err
	}
	var reply ObservationClaimReply
	if !decodeObservationPacket(raw, &reply) || !validGuardObservationHandle(reply.Reservation) {
		return nil, ownerhttp.ErrInvalidResponse
	}
	now := time.Now()
	reserved, err := c.openings.VerifyProjectionMetadataReservation(now, reply.Reservation, opening)
	if err != nil || opening.VerifyClaim(now, predecessors, reserved.Claim) != nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrInvalidResponse
	}
	return &projectionMetadataClientClaim{window: w, opening: opening, reserved: reserved, reservation: reply.Reservation}, nil
}

type projectionMetadataClientClaim struct {
	window      *projectionMetadataClientWindow
	opening     workloadobservation.VerifiedObservationOpening
	reserved    workloadobservation.ReservedObservationStep
	reservation string
}

func (r *projectionMetadataClientClaim) Advance(ctx context.Context, applied workloadobservation.ProjectionMetadataAppliedACL) (workloadobservation.ObservationOutcome, error) {
	if ctx == nil {
		return workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidRequest
	}
	w := r.window
	ctx, cancel := context.WithDeadline(ctx, w.Deadline())
	defer cancel()
	digest, err := applied.ResultDigest(w.requestDigest)
	if err != nil || ctx.Err() != nil {
		return workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidRequest
	}
	now := time.Now().UTC()
	receipt, err := w.client.signer.Sign(now, workloadobservation.OwnerReceipt{Slot: r.reserved.Slot, ResultDigest: digest, MeasuredAt: now})
	outcome := workloadobservation.ObservationOutcome{Claim: r.reserved.Claim, ResultDigest: digest, MeasuredAt: now, Receipt: receipt}
	if err != nil || r.opening.VerifyOutcome(now, outcome) != nil {
		return workloadobservation.ObservationOutcome{}, ownerhttp.ErrInvalidRequest
	}
	request := ProjectionMetadataAdvanceRequest{ProjectionMetadataLifecycleRequest: w.request, Applied: applied, Outcome: outcome,
		Opening: w.signed.Openings[workloadobservation.ProjectionMetadataTransitionStep-1], Selector: r.opening.SelectorDigest(), Reservation: r.reservation}
	if _, err := w.client.post(ctx, w.client.advance, request, true); err != nil {
		return workloadobservation.ObservationOutcome{}, err
	}
	return outcome, nil
}

func (w *projectionMetadataClientWindow) Seal(ctx context.Context, applied workloadobservation.ProjectionMetadataAppliedACL,
	outcomes []workloadobservation.ObservationOutcome,
) error {
	if ctx == nil {
		return ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithDeadline(ctx, w.Deadline())
	defer cancel()
	step := workloadobservation.ProjectionMetadataTransitionStep
	if len(outcomes) != projectionMetadataSteps || !matchesProjectionMetadataApplied(w.requestDigest, applied, outcomes[step-1]) {
		return ownerhttp.ErrInvalidRequest
	}
	for i, outcome := range outcomes {
		if !validProjectionMetadataOutcome(outcome, uint16(i+1)) {
			return ownerhttp.ErrInvalidRequest
		}
	}
	if w.verified.VerifyOutcomes(time.Now(), outcomes) != nil {
		return ownerhttp.ErrInvalidRequest
	}
	_, err := w.client.post(ctx, w.client.seal, ProjectionMetadataSealRequest{ProjectionMetadataLifecycleRequest: w.request,
		CloseHandle: w.signed.CloseHandle, Applied: applied, Outcomes: outcomes}, true)
	return err
}

func (c *ProjectionMetadataLifecycleClient) post(ctx context.Context, transport *ownerhttp.Client, input any, noContent bool) ([]byte, error) {
	payload, err := json.Marshal(input)
	if err != nil {
		return nil, ownerhttp.ErrInvalidRequest
	}
	bearer, err := c.token(ctx)
	if err != nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	if noContent {
		if err := transport.PostAuthorizedNoContent(ctx, payload, bearer); err != nil || ctx.Err() != nil {
			return nil, ownerhttp.ErrUnavailable
		}
		return nil, nil
	}
	raw, err := transport.PostAuthorized(ctx, payload, bearer)
	if err != nil || ctx.Err() != nil {
		return nil, ownerhttp.ErrUnavailable
	}
	return raw, nil
}
