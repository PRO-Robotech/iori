// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// PublishedProjectionPath is the reconciler-only inventory reader.
const PublishedProjectionPath = "/v1/read-vault-published-projection-candidates"

const (
	maxPublishedProjectionResponse = 32 << 10
	publishedProjectionPage        = "page"
	publishedProjectionAbsent      = "absent"
	publishedProjectionStale       = "stale"
)

type publishedProjectionPacket struct {
	Version int `json:"version"`
	PublishedProjectionRequest
}

type publishedProjectionReply struct {
	Version       int                      `json:"version"`
	AttemptID     string                   `json:"attemptId"`
	RequestDigest string                   `json:"requestDigest"`
	Result        string                   `json:"result"`
	Page          *PublishedProjectionPage `json:"page,omitempty"`
}

type publishedProjectionAccess map[string]map[ProjectionIntentEnrollment]struct{}

func configuredPublishedProjection(authority *ProjectionAuthority, peers map[string]struct{}, projects map[RoleProject]struct{},
	reconcilers []string, enrollments []PublishedProjectionEnrollment,
) (publishedProjectionAccess, bool) {
	if len(enrollments) == 0 {
		return nil, true
	}
	approved, ok := configuredProjectionReconcilers(peers, reconcilers)
	if !ok {
		return nil, false
	}
	access := make(publishedProjectionAccess, len(approved))
	for _, enrollment := range enrollments {
		peer, scope := enrollment.CallerURI, enrollment.Scope
		if _, allowed := approved[peer]; !allowed || !validProjectionEnrollment(authority, projects, scope) {
			return nil, false
		}
		if access[peer] == nil {
			access[peer] = make(map[ProjectionIntentEnrollment]struct{})
		}
		if _, duplicate := access[peer][scope]; duplicate {
			return nil, false
		}
		access[peer][scope] = struct{}{}
	}
	return access, true
}

func (h *projectionAuthorityHandler) servePublishedVersions(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState,
	peer string, raw []byte,
) {
	var packet publishedProjectionPacket
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != projectionAuthorityVersion || !packet.PublishedProjectionRequest.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if _, allowed := h.published[peer][packet.Scope]; !allowed ||
		packet.InstallationID != h.authority.profile.InstallationID || packet.ProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	page, err := h.authority.readPublishedVersions(ctx, packet.PublishedProjectionRequest)
	reply := publishedProjectionReply{Version: packet.Version, AttemptID: packet.AttemptID, RequestDigest: taggedSHA256(raw), Page: page}
	switch {
	case errors.Is(err, ErrPublishedProjectionStale):
		reply.Result = publishedProjectionStale
	case err != nil:
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	case page == nil:
		reply.Result = publishedProjectionAbsent
	default:
		reply.Result = publishedProjectionPage
	}
	h.writeReply(ctx, w, state, reply, maxPublishedProjectionResponse)
}

type PublishedProjectionClient struct {
	client *ownerhttp.Client
}

func NewPublishedProjectionClient(cfg ownerhttp.Config) (*PublishedProjectionClient, error) {
	client, err := newProjectionAuthorityTransport(cfg, PublishedProjectionPath, maxPublishedProjectionResponse)
	if err != nil {
		return nil, err
	}
	return &PublishedProjectionClient{client: client}, nil
}

// ReadPublishedVersions returns nil without error only for a confirmed absent
// Environment in an observation without a cursor. A continuation at a changed
// epoch discards all preceding pages.
func (c *PublishedProjectionClient) ReadPublishedVersions(ctx context.Context, input PublishedProjectionRequest) (*PublishedProjectionPage, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if !input.valid() {
		return nil, vaultkv.ErrInvalid
	}
	body, err := projectionAuthorityJSON(publishedProjectionPacket{Version: projectionAuthorityVersion, PublishedProjectionRequest: input})
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply publishedProjectionReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != projectionAuthorityVersion ||
		reply.AttemptID != input.AttemptID || reply.RequestDigest != taggedSHA256(body) {
		return nil, vaultkv.ErrUnavailable
	}
	switch {
	case reply.Result == publishedProjectionStale && reply.Page == nil && input.After != nil:
		return nil, ErrPublishedProjectionStale
	case reply.Result == publishedProjectionAbsent && reply.Page == nil && input.After == nil:
		return nil, nil
	case reply.Result == publishedProjectionPage && reply.Page != nil:
		if _, ok := reply.Page.Selectors(input); ok && ctx.Err() == nil {
			return reply.Page, nil
		}
	}
	return nil, vaultkv.ErrUnavailable
}
