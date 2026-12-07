// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// PendingProjectionPath is the reconciler-only discovery endpoint.
const PendingProjectionPath = "/v1/read-vault-pending-projection-candidates"

const maxPendingProjectionResponse = 512 << 10

type pendingProjectionAccess struct {
	peers       map[string]struct{}
	enrollments map[ProjectionIntentEnrollment]struct{}
}

type pendingProjectionPacket struct {
	Version int `json:"version"`
	PendingProjectionRequest
}

type pendingProjectionReply struct {
	Version       int                           `json:"version"`
	AttemptID     string                        `json:"attemptId"`
	RequestDigest string                        `json:"requestDigest"`
	Candidates    []ProjectionCandidateSelector `json:"candidates"`
}

func configuredPendingProjection(authority *ProjectionAuthority, peers map[string]struct{}, projects map[RoleProject]struct{},
	reconcilers []string, enrollments []ProjectionIntentEnrollment,
) (*pendingProjectionAccess, bool) {
	if len(reconcilers) == 0 && len(enrollments) == 0 {
		return nil, true
	}
	if len(reconcilers) == 0 || len(enrollments) == 0 || !protectedDependencies(authority.pending) {
		return nil, false
	}
	access := &pendingProjectionAccess{
		peers: make(map[string]struct{}, len(reconcilers)), enrollments: make(map[ProjectionIntentEnrollment]struct{}, len(enrollments)),
	}
	for _, reconciler := range reconcilers {
		_, allowed := peers[reconciler]
		if _, duplicate := access.peers[reconciler]; duplicate || !allowed {
			return nil, false
		}
		access.peers[reconciler] = struct{}{}
	}
	for _, enrollment := range enrollments {
		_, allowed := projects[RoleProject{AccountID: enrollment.AccountID, ProjectID: enrollment.ProjectID}]
		if _, duplicate := access.enrollments[enrollment]; duplicate || !allowed || !enrollment.Valid() ||
			authority.clientBindings[enrollment.PrimaryClientID] == "" {
			return nil, false
		}
		access.enrollments[enrollment] = struct{}{}
	}
	return access, true
}

func (h *projectionAuthorityHandler) servePendingCandidates(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, raw []byte) {
	var packet pendingProjectionPacket
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != projectionAuthorityVersion || !packet.PendingProjectionRequest.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if _, allowed := h.discovery.enrollments[packet.Scope]; !allowed ||
		packet.InstallationID != h.authority.profile.InstallationID || packet.ProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	candidates, err := h.authority.readPendingCandidates(ctx, packet.PendingProjectionRequest)
	if err != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	h.writeReply(ctx, w, state, pendingProjectionReply{
		Version: packet.Version, AttemptID: packet.AttemptID, RequestDigest: taggedSHA256(raw), Candidates: candidates,
	}, maxPendingProjectionResponse)
}

// PendingProjectionClient uses a dedicated discovery path. It is only opened
// by the reconciler and sends the caller's installed mTLS identity.
type PendingProjectionClient struct {
	client *ownerhttp.Client
}

func NewPendingProjectionClient(cfg ownerhttp.Config) (*PendingProjectionClient, error) {
	client, err := newProjectionAuthorityTransport(cfg, PendingProjectionPath, maxPendingProjectionResponse)
	if err != nil {
		return nil, err
	}
	return &PendingProjectionClient{client: client}, nil
}

func (c *PendingProjectionClient) ReadPendingCandidates(ctx context.Context, input PendingProjectionRequest) ([]ProjectionCandidateSelector, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if !input.valid() {
		return nil, vaultkv.ErrInvalid
	}
	body, err := projectionAuthorityJSON(pendingProjectionPacket{Version: projectionAuthorityVersion, PendingProjectionRequest: input})
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply pendingProjectionReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != projectionAuthorityVersion ||
		reply.AttemptID != input.AttemptID || reply.RequestDigest != taggedSHA256(body) || !input.MatchesCandidates(reply.Candidates) || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return reply.Candidates, nil
}
