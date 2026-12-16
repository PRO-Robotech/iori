// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// ProjectProjectionPath is the reconciler-only Project Environment inventory.
const ProjectProjectionPath = "/v1/read-vault-project-environments"

const (
	projectProjectionVersion     = 2
	maxProjectProjectionResponse = 32 << 10
)

type projectProjectionPacket struct {
	Version int `json:"version"`
	ProjectProjectionRequest
	EpochOnly     bool                     `json:"epochOnly,omitempty"`
	WALGeneration string                   `json:"walGeneration,omitempty"`
	After         *projectProjectionCursor `json:"after,omitempty"`
}

func (p projectProjectionPacket) valid() bool {
	if p.Version != projectProjectionVersion || !p.ProjectProjectionRequest.valid() {
		return false
	}
	if p.EpochOnly {
		return p.WALGeneration == "" && p.After == nil
	}
	return validProjectWALGeneration(p.WALGeneration) && (p.After == nil || p.After.valid())
}

type projectProjectionReply struct {
	Version       int                     `json:"version"`
	AttemptID     string                  `json:"attemptId"`
	RequestDigest string                  `json:"requestDigest"`
	Epoch         *projectProjectionEpoch `json:"epoch,omitempty"`
	Page          *projectProjectionPage  `json:"page,omitempty"`
}

type projectProjectionAccess map[string]map[ProjectProjectionScope]struct{}

func configuredProjectProjection(authority *ProjectionAuthority, approved map[string]struct{}, projects map[RoleProject]struct{},
	enrollments []ProjectProjectionEnrollment,
) (projectProjectionAccess, bool) {
	access := make(projectProjectionAccess)
	for _, enrollment := range enrollments {
		peer, scope := enrollment.CallerURI, enrollment.Scope
		_, allowed := approved[peer]
		_, installed := projects[RoleProject{AccountID: scope.AccountID, ProjectID: scope.ProjectID}]
		vaultClient := authority.clientBindings[scope.PrimaryClientID]
		if !allowed || !installed || !scope.Valid() || vaultClient == "" || authority.vaultClients[vaultClient] != scope.PrimaryClientID {
			return nil, false
		}
		if access[peer] == nil {
			access[peer] = make(map[ProjectProjectionScope]struct{})
		}
		if _, duplicate := access[peer][scope]; duplicate {
			return nil, false
		}
		access[peer][scope] = struct{}{}
	}
	return access, true
}

func (h *projectionAuthorityHandler) serveProjectEnvironments(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState,
	peer string, raw []byte,
) {
	var packet projectProjectionPacket
	if !jwsv1.DecodeCanonical(raw, &packet) || !packet.valid() {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if _, allowed := h.projectEnrollments[peer][packet.Scope]; !allowed ||
		packet.InstallationID != h.authority.profile.InstallationID || packet.ProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	reply := projectProjectionReply{Version: packet.Version, AttemptID: packet.AttemptID, RequestDigest: taggedSHA256(raw)}
	var err error
	if packet.EpochOnly {
		reply.Epoch, err = h.authority.readProjectEpoch(ctx, packet.Scope)
	} else {
		reply.Page, err = h.authority.readProjectPage(ctx, packet)
	}
	if err != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	h.writeReply(ctx, w, state, reply, maxProjectProjectionResponse)
}

func (h *projectionAuthorityHandler) authorizeProjectionDiscovery(ctx context.Context, w http.ResponseWriter, peer string,
	scope ProjectionIntentEnrollment, staticallyEnrolled bool,
) bool {
	if h.isHumanReconciler(peer) && isHumanProjectionSubject(scope.SubjectID) {
		return h.authorizeHumanProjection(ctx, w, scope)
	}
	projectEnrollments := h.projectEnrollments[peer]
	if staticallyEnrolled && projectEnrollments == nil {
		return true
	}
	if _, allowed := projectEnrollments[scope.projectScope()]; !allowed {
		projectionAuthorityError(w, http.StatusForbidden)
		return false
	}
	registered, err := h.authority.projectEnvironmentRegistered(ctx, scope)
	if err != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return false
	}
	if !registered {
		projectionAuthorityError(w, http.StatusForbidden)
	}
	return registered
}

// ProjectProjectionClient reads the complete inventory via the reconciler's
// pinned private mTLS transport.
type ProjectProjectionClient struct {
	client *ownerhttp.Client
}

var _ ProjectProjectionSource = (*ProjectProjectionClient)(nil)

func NewProjectProjectionClient(cfg ownerhttp.Config) (*ProjectProjectionClient, error) {
	client, err := newProjectionAuthorityTransport(cfg, ProjectProjectionPath, maxProjectProjectionResponse)
	if err != nil {
		return nil, err
	}
	return &ProjectProjectionClient{client: client}, nil
}

func (c *ProjectProjectionClient) ReadProjectEnvironments(ctx context.Context, input ProjectProjectionRequest) ([]ProjectProjectionEnvironment, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if !input.valid() {
		return nil, vaultkv.ErrInvalid
	}
	epochRequest := projectProjectionPacket{Version: projectProjectionVersion, ProjectProjectionRequest: input, EpochOnly: true}
	initial, err := c.readProjectReply(ctx, epochRequest)
	if err != nil {
		return nil, err
	}
	epoch := *initial.Epoch
	environments := make([]ProjectProjectionEnvironment, 0, epoch.Count)
	pageRequest := projectProjectionPacket{Version: projectProjectionVersion, ProjectProjectionRequest: input, WALGeneration: epoch.WALGeneration}
	for remaining := epoch.Count; remaining > 0; {
		reply, err := c.challengeProjectReply(ctx, pageRequest)
		if err != nil {
			return nil, err
		}
		page := reply.Page
		scanned := int64(page.Scanned)
		if scanned == 0 || scanned > remaining || (page.Next == nil) != (scanned == remaining) {
			return nil, vaultkv.ErrUnavailable
		}
		environments = append(environments, page.Environments...)
		remaining -= scanned
		pageRequest.After = page.Next
	}
	final, err := c.challengeProjectReply(ctx, epochRequest)
	if err != nil || ctx.Err() != nil || *final.Epoch != epoch || !input.MatchesEnvironments(environments) {
		return nil, vaultkv.ErrUnavailable
	}
	return environments, nil
}

func (c *ProjectProjectionClient) challengeProjectReply(ctx context.Context, request projectProjectionPacket) (projectProjectionReply, error) {
	attempt, err := uuid.NewRandom()
	if err != nil {
		return projectProjectionReply{}, vaultkv.ErrUnavailable
	}
	request.AttemptID = attempt.String()
	return c.readProjectReply(ctx, request)
}

func (c *ProjectProjectionClient) readProjectReply(ctx context.Context, request projectProjectionPacket) (projectProjectionReply, error) {
	body, err := projectionAuthorityJSON(request)
	if err != nil {
		return projectProjectionReply{}, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply projectProjectionReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != request.Version ||
		reply.AttemptID != request.AttemptID || reply.RequestDigest != taggedSHA256(body) {
		return projectProjectionReply{}, vaultkv.ErrUnavailable
	}
	if request.EpochOnly && reply.Page == nil && reply.Epoch != nil && reply.Epoch.valid() {
		return reply, nil
	}
	if !request.EpochOnly && reply.Epoch == nil && reply.Page != nil && reply.Page.valid(request) {
		return reply, nil
	}
	return projectProjectionReply{}, vaultkv.ErrUnavailable
}
