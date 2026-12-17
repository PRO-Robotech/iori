// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// HumanProjectionPath serves durable scope hints on the reconciler mTLS lane.
const HumanProjectionPath = "/v1/read-vault-human-projection-scopes"

const maxHumanProjectionResponse = 32 << 10

type humanProjectionPacket struct {
	Version int `json:"version"`
	HumanProjectionRequest
}

type humanProjectionReply struct {
	Version       int    `json:"version"`
	AttemptID     string `json:"attemptId"`
	RequestDigest string `json:"requestDigest"`
	HumanProjectionPage
}

func configuredHumanProjection(authority *ProjectionAuthority, peers map[string]struct{}, binding HumanProjectionEnrollment) bool {
	_, caller := peers[binding.CallerURI]
	_, proof := peers[binding.ProofCallerURI]
	primary := binding.PrimaryClientID
	vault, bound := authority.clientBindings[primary]
	return caller && proof && binding.CallerURI != binding.ProofCallerURI && bound &&
		authority.vaultClients[vault] == primary &&
		protectedDependencies(authority.humanProjection, authority.pending, authority.published)
}

func (h *projectionAuthorityHandler) serveHumanProjection(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, raw []byte) {
	var packet humanProjectionPacket
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != projectionAuthorityVersion || !packet.HumanProjectionRequest.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	primary := h.humanProjection.PrimaryClientID
	if packet.InstallationID != h.authority.profile.InstallationID || packet.ProfileDigest != h.authority.profile.VaultProfileDigest ||
		(packet.After != nil && packet.After.PrimaryClientID != primary) {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	result, err := h.authority.humanProjection.ReadVaultHumanProjectionPage(ctx, primary, humanProjectionPosition(packet.After))
	if err != nil || ctx.Err() != nil || result.Scopes == nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	page := HumanProjectionPage{Enrollments: make([]ProjectionIntentEnrollment, 0, len(result.Scopes))}
	for _, scope := range result.Scopes {
		page.Enrollments = append(page.Enrollments, humanProjectionEnrollment(scope, primary))
	}
	if result.Next != nil {
		page.Next = new(humanProjectionEnrollment(*result.Next, primary))
	}
	if !page.Matches(packet.After, primary) {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	h.writeReply(ctx, w, state, humanProjectionReply{Version: packet.Version, AttemptID: packet.AttemptID,
		RequestDigest: taggedSHA256(raw), HumanProjectionPage: page}, maxHumanProjectionResponse)
}

func humanProjectionPosition(after *ProjectionIntentEnrollment) *store.VaultHumanProjectionScope {
	if after == nil {
		return nil
	}
	return new(humanProjectionStoreScope(*after))
}

func (h *projectionAuthorityHandler) isHumanReconciler(peer string) bool {
	return h.humanProjection != nil && peer == h.humanProjection.CallerURI
}

func (h *projectionAuthorityHandler) isHumanProofPeer(peer string) bool {
	return h.humanProjection != nil && peer == h.humanProjection.ProofCallerURI
}

func (h *projectionAuthorityHandler) allowsHumanProjectionScope(scope ProjectionIntentEnrollment) bool {
	return scope.PrimaryClientID == h.humanProjection.PrimaryClientID && validHumanProjectionScope(scope)
}

// authorizeHumanProjection scopes an inventory or candidate read to a
// retained human reservation. The caller has already authenticated the peer.
func (h *projectionAuthorityHandler) authorizeHumanProjection(ctx context.Context, w http.ResponseWriter, scope ProjectionIntentEnrollment) bool {
	if !h.allowsHumanProjectionScope(scope) {
		projectionAuthorityError(w, http.StatusForbidden)
		return false
	}
	exists, err := h.authority.humanProjection.ReadVaultHumanProjectionScope(ctx, scope.PrimaryClientID, humanProjectionStoreScope(scope))
	if err != nil || ctx.Err() != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return false
	}
	if !exists {
		projectionAuthorityError(w, http.StatusForbidden)
	}
	return exists
}

type HumanProjectionClient struct {
	client *ownerhttp.Client
}

func NewHumanProjectionClient(cfg ownerhttp.Config) (*HumanProjectionClient, error) {
	client, err := newProjectionAuthorityTransport(cfg, HumanProjectionPath, maxHumanProjectionResponse)
	if err != nil {
		return nil, err
	}
	return &HumanProjectionClient{client: client}, nil
}

func (c *HumanProjectionClient) ReadHumanProjectionPage(ctx context.Context, input HumanProjectionRequest) (*HumanProjectionPage, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if !input.valid() {
		return nil, vaultkv.ErrInvalid
	}
	body, err := projectionAuthorityJSON(humanProjectionPacket{Version: projectionAuthorityVersion, HumanProjectionRequest: input})
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply humanProjectionReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != projectionAuthorityVersion ||
		reply.AttemptID != input.AttemptID || reply.RequestDigest != taggedSHA256(body) {
		return nil, vaultkv.ErrUnavailable
	}
	var primary string
	if input.After != nil {
		primary = input.After.PrimaryClientID
	} else if len(reply.Enrollments) != 0 {
		primary = reply.Enrollments[0].PrimaryClientID
	}
	if !reply.HumanProjectionPage.Matches(input.After, primary) {
		return nil, vaultkv.ErrUnavailable
	}
	return &reply.HumanProjectionPage, nil
}
