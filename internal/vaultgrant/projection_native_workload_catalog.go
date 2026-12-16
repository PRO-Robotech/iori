// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NativeWorkloadCatalogPath serves one page to the installed workload runtime peer.
const NativeWorkloadCatalogPath = "/v1/read-native-workload-candidates"

const (
	maxNativeWorkloadCatalogRequest  = 1 << 10
	maxNativeWorkloadCatalogResponse = 64 << 10
)

// NativeWorkloadRoutes installs the private runtime peer for one workload
// target. List resolves enrolled candidates for one Project. Read independently
// verifies the requested identity against the current assignment and native
// Kubernetes UIDs. A nil Read result with no error is definitive withdrawal.
type NativeWorkloadRoutes struct {
	CallerURI        string
	ProofCallerURI   string
	RuntimeCallerURI string
	TargetID         string
	List             func(context.Context, string) (NativeWorkloadPage, error)
	Read             func(context.Context, RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error)
	// History enables the read-only key history route.
	History func(context.Context, string) (NativeWorkloadKeyPage, error)
}

type NativeWorkloadCandidate struct {
	Identity      RuntimeBindingIdentity `json:"identity"`
	DeploymentUID string                 `json:"deploymentUid"`
	Generation    int64                  `json:"generation,string"`
	Revision      int64                  `json:"revision,string"`
}

// NativeWorkloadApplication identifies the scope of an uncertain candidate.
// No rules for this application can be derived from the rest of the page.
type NativeWorkloadApplication struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
}

// NativeWorkloadPage is one Project's candidate scan. An empty page may still
// carry the position to resume the scan.
type NativeWorkloadPage struct {
	Candidates              []NativeWorkloadCandidate   `json:"candidates"`
	UnavailableApplications []NativeWorkloadApplication `json:"unavailableApplications,omitempty"`
	NextProjectID           string                      `json:"nextProjectId,omitempty"`
}

type nativeWorkloadCatalogRequest struct {
	Version            int    `json:"version"`
	InstallationID     string `json:"installationId"`
	VaultProfileDigest string `json:"vaultProfileDigest"`
	AttemptID          string `json:"attemptId"`
	AfterProjectID     string `json:"afterProjectId,omitempty"`
}

type nativeWorkloadCatalogReply struct {
	Version       int    `json:"version"`
	AttemptID     string `json:"attemptId"`
	RequestDigest string `json:"requestDigest"`
	NativeWorkloadPage
}

func validNativeRuntimeIdentity(identity RuntimeBindingIdentity) bool {
	return identity.valid() && validNativeWorkload(identity) && ids.IsValid(identity.ProjectID, "prj") &&
		identity.NamespaceUID != identity.ServiceAccountUID
}

func (p NativeWorkloadPage) valid(afterProjectID string) bool {
	if p.Candidates == nil || len(p.Candidates)+len(p.UnavailableApplications) > store.MaxControllerTargets ||
		(p.NextProjectID != "" && (!ids.IsValid(p.NextProjectID, "prj") || p.NextProjectID <= afterProjectID)) {
		return false
	}
	if len(p.Candidates) == 0 && len(p.UnavailableApplications) == 0 {
		return true
	}
	var first RuntimeBindingIdentity
	if len(p.Candidates) != 0 {
		first = p.Candidates[0].Identity
	} else {
		first.AccountID = p.UnavailableApplications[0].AccountID
		first.ProjectID = p.UnavailableApplications[0].ProjectID
	}
	if first.ProjectID <= afterProjectID || (p.NextProjectID != "" && p.NextProjectID != first.ProjectID) {
		return false
	}
	previousApp := ""
	for _, app := range p.UnavailableApplications {
		if app.AccountID != first.AccountID || app.ProjectID != first.ProjectID ||
			!ids.IsValid(app.AccountID, "acc") || !ids.IsValid(app.ProjectID, "prj") ||
			!jwsv1.ValidApplicationID(app.ApplicationID) || app.ApplicationID <= previousApp {
			return false
		}
		previousApp = app.ApplicationID
	}
	deployments := make(map[string]struct{}, len(p.Candidates))
	var previousEnvironment string
	for _, candidate := range p.Candidates {
		identity := candidate.Identity
		_, duplicate := deployments[candidate.DeploymentUID]
		if !validNativeRuntimeIdentity(identity) || identity.AccountID != first.AccountID || identity.ProjectID != first.ProjectID ||
			identity.ClusterID != first.ClusterID || identity.NamespaceUID != first.NamespaceUID ||
			identity.EnvironmentID <= previousEnvironment || !jwsv1.ValidJTI(candidate.DeploymentUID) || duplicate ||
			candidate.DeploymentUID == identity.NamespaceUID || candidate.DeploymentUID == identity.ServiceAccountUID ||
			candidate.Generation < 1 || candidate.Revision < 1 {
			return false
		}
		previousEnvironment = identity.EnvironmentID
		deployments[candidate.DeploymentUID] = struct{}{}
	}
	return true
}

func (h *projectionAuthorityHandler) isNativeWorkloadPeer(peer string) bool {
	return h.nativeWorkloads != nil && (peer == h.nativeWorkloads.CallerURI ||
		(peer != "" && peer == h.nativeWorkloads.ProofCallerURI))
}

func (h *projectionAuthorityHandler) isWorkloadTargetReader(peer string) bool {
	return h.nativeWorkloads != nil && peer != "" && peer == h.nativeWorkloads.RuntimeCallerURI
}

func (h *projectionAuthorityHandler) serveNativeWorkloadCatalog(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, raw []byte) {
	var request nativeWorkloadCatalogRequest
	if !jwsv1.DecodeCanonical(raw, &request) || request.Version != projectionAuthorityVersion || !jwsv1.ValidJTI(request.AttemptID) ||
		(request.AfterProjectID != "" && !ids.IsValid(request.AfterProjectID, "prj")) {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if request.InstallationID != h.authority.profile.InstallationID || request.VaultProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	if ctx.Err() != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	page, err := h.nativeWorkloads.List(ctx, request.AfterProjectID)
	if page.Candidates == nil {
		page.Candidates = []NativeWorkloadCandidate{}
	}
	if err != nil || ctx.Err() != nil || !page.valid(request.AfterProjectID) {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	h.writeReply(ctx, w, state, nativeWorkloadCatalogReply{
		Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(raw), NativeWorkloadPage: page,
	}, maxNativeWorkloadCatalogResponse)
}

type NativeWorkloadCatalogClient struct {
	client                           *ownerhttp.Client
	history                          *ownerhttp.Client
	installation, vaultProfileDigest string
}

func NewNativeWorkloadCatalogClient(cfg ownerhttp.Config, installation, vaultProfileDigest string) (*NativeWorkloadCatalogClient, error) {
	if !jwsv1.ValidID(installation) || !sha256Tag.MatchString(vaultProfileDigest) {
		return nil, vaultkv.ErrInvalid
	}
	client, err := newProjectionAuthorityTransport(cfg, NativeWorkloadCatalogPath, maxNativeWorkloadCatalogResponse)
	if err != nil {
		return nil, err
	}
	history, err := newProjectionAuthorityTransport(cfg, NativeWorkloadHistoryPath, maxNativeWorkloadCatalogResponse)
	if err != nil {
		return nil, err
	}
	return &NativeWorkloadCatalogClient{client: client, history: history, installation: installation, vaultProfileDigest: vaultProfileDigest}, nil
}

// ReadNativeWorkloads reads a fresh challenge-bound candidate page.
func (c *NativeWorkloadCatalogClient) ReadNativeWorkloads(ctx context.Context, afterProjectID string) (NativeWorkloadPage, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	if afterProjectID != "" && !ids.IsValid(afterProjectID, "prj") {
		return NativeWorkloadPage{}, vaultkv.ErrInvalid
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	request := nativeWorkloadCatalogRequest{Version: projectionAuthorityVersion, InstallationID: c.installation,
		VaultProfileDigest: c.vaultProfileDigest, AttemptID: attempt.String(), AfterProjectID: afterProjectID}
	body, err := projectionAuthorityJSON(request)
	if err != nil {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply nativeWorkloadCatalogReply
	if err != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != request.Version || reply.AttemptID != request.AttemptID ||
		reply.RequestDigest != taggedSHA256(body) || ctx.Err() != nil || !reply.NativeWorkloadPage.valid(afterProjectID) {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	return reply.NativeWorkloadPage, nil
}
