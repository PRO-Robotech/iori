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

type projectionDiscoveryAccess struct {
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

func configuredProjectionDiscovery(authority *ProjectionAuthority, approved map[string]struct{}, projects map[RoleProject]struct{},
	enrollments []ProjectionIntentEnrollment,
) (projectionDiscoveryAccess, bool) {
	if len(enrollments) == 0 {
		return projectionDiscoveryAccess{}, true
	}
	if len(approved) == 0 {
		return projectionDiscoveryAccess{}, false
	}
	access := projectionDiscoveryAccess{
		peers: approved, enrollments: make(map[ProjectionIntentEnrollment]struct{}, len(enrollments)),
	}
	for _, enrollment := range enrollments {
		if _, duplicate := access.enrollments[enrollment]; duplicate || !validProjectionEnrollment(authority, projects, enrollment) {
			return projectionDiscoveryAccess{}, false
		}
		access.enrollments[enrollment] = struct{}{}
	}
	return access, true
}

func configuredProjectionReconcilers(peers map[string]struct{}, reconcilers []string) (map[string]struct{}, bool) {
	approved := make(map[string]struct{}, len(reconcilers))
	for _, reconciler := range reconcilers {
		_, allowed := peers[reconciler]
		if _, duplicate := approved[reconciler]; duplicate || !allowed {
			return nil, false
		}
		approved[reconciler] = struct{}{}
	}
	return approved, true
}

func validProjectionEnrollment(authority *ProjectionAuthority, projects map[RoleProject]struct{}, scope ProjectionIntentEnrollment) bool {
	_, allowed := projects[RoleProject{AccountID: scope.AccountID, ProjectID: scope.ProjectID}]
	return allowed && scope.Valid() && authority.clientBindings[scope.PrimaryClientID] != ""
}

func (h *projectionAuthorityHandler) servePendingCandidates(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, peer string, raw []byte) {
	var packet pendingProjectionPacket
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != projectionAuthorityVersion || !packet.PendingProjectionRequest.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if packet.InstallationID != h.authority.profile.InstallationID || packet.ProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	_, staticallyEnrolled := h.discovery.enrollments[packet.Scope]
	_, staticPeer := h.discovery.peers[peer]
	if !h.authorizeProjectionDiscovery(ctx, w, peer, packet.Scope, staticPeer && staticallyEnrolled) {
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
