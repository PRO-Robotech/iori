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
	// QualificationCallerURI grants only the database target read used by the CNPG audit reader.
	QualificationCallerURI string
	TargetID               string
	List                   func(context.Context, string) (NativeWorkloadPage, error)
	Read                   func(context.Context, RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error)
	// History enables global key history.
	History func(context.Context, string) (NativeWorkloadKeyPage, error)
	// Scoped reads have dedicated callbacks so they never invoke a global scan.
	ListApplication    func(context.Context, NativeWorkloadApplication) (NativeWorkloadPage, error)
	ApplicationHistory func(context.Context, NativeWorkloadApplication, string) (NativeWorkloadKeyPage, error)
	// ReadDatabaseTarget verifies the exact installed scope, assignment and
	// live federation. Only a nil result with no error confirms withdrawal.
	ReadDatabaseTarget   func(context.Context, store.Address) (*ioriv1.ControllerTarget, error)
	JobTargetID          string
	ReadJobTarget        func(context.Context, store.Address) (*ioriv1.ControllerTarget, error)
	ReadJobBindingTarget func(context.Context, RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error)
}

type NativeWorkloadCandidate struct {
	Identity      RuntimeBindingIdentity `json:"identity"`
	DeploymentUID string                 `json:"deploymentUid"`
	JobTargetID   string                 `json:"jobTargetId,omitempty"`
	Generation    int64                  `json:"generation,string"`
	Revision      int64                  `json:"revision,string"`
}

// NativeWorkloadApplication identifies an exact application in the catalog.
type NativeWorkloadApplication struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
}

// Valid reports whether the application has exact native workload coordinates.
func (a NativeWorkloadApplication) Valid() bool {
	return ids.IsValid(a.AccountID, "acc") && ids.IsValid(a.ProjectID, "prj") && jwsv1.ValidApplicationID(a.ApplicationID)
}

func (a *NativeWorkloadApplication) includes(accountID, projectID, applicationID string) bool {
	return a == nil || (a.AccountID == accountID && a.ProjectID == projectID && a.ApplicationID == applicationID)
}

// NativeWorkloadPage holds candidates for one Project or one exact application.
// UnavailableApplications marks applications whose candidates could not all be
// resolved. A Project scan may carry a continuation even when the page is empty.
type NativeWorkloadPage struct {
	Candidates              []NativeWorkloadCandidate   `json:"candidates"`
	UnavailableApplications []NativeWorkloadApplication `json:"unavailableApplications,omitempty"`
	NextProjectID           string                      `json:"nextProjectId,omitempty"`
}

type nativeWorkloadCatalogRequest struct {
	Version            int                        `json:"version"`
	InstallationID     string                     `json:"installationId"`
	VaultProfileDigest string                     `json:"vaultProfileDigest"`
	AttemptID          string                     `json:"attemptId"`
	AfterProjectID     string                     `json:"afterProjectId,omitempty"`
	Application        *NativeWorkloadApplication `json:"application,omitempty"`
}

func (r nativeWorkloadCatalogRequest) validScope() bool {
	if r.Application != nil {
		return r.AfterProjectID == "" && r.Application.Valid()
	}
	return r.AfterProjectID == "" || ids.IsValid(r.AfterProjectID, "prj")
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

func (p NativeWorkloadPage) valid(afterProjectID string, application *NativeWorkloadApplication) bool {
	if p.Candidates == nil || len(p.Candidates)+len(p.UnavailableApplications) > store.MaxControllerTargets ||
		(application != nil && p.NextProjectID != "") ||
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
			!app.Valid() || !application.includes(app.AccountID, app.ProjectID, app.ApplicationID) || app.ApplicationID <= previousApp {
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
			!application.includes(identity.AccountID, identity.ProjectID, identity.ApplicationID) ||
			identity.ClusterID != first.ClusterID || identity.NamespaceUID != first.NamespaceUID ||
			identity.EnvironmentID <= previousEnvironment ||
			candidate.Generation < 1 || candidate.Revision < 1 {
			return false
		}
		previousEnvironment = identity.EnvironmentID
		if candidate.JobTargetID != "" {
			if candidate.JobTargetID != "native-jobs" || candidate.Generation != 1 || candidate.DeploymentUID != "" {
				return false
			}
		} else {
			if !jwsv1.ValidJTI(candidate.DeploymentUID) || duplicate ||
				candidate.DeploymentUID == identity.NamespaceUID || candidate.DeploymentUID == identity.ServiceAccountUID {
				return false
			}
			deployments[candidate.DeploymentUID] = struct{}{}
		}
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
		!request.validScope() {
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
	var page NativeWorkloadPage
	var err error
	if request.Application == nil {
		page, err = h.nativeWorkloads.List(ctx, request.AfterProjectID)
	} else {
		if h.nativeWorkloads.ListApplication == nil {
			projectionAuthorityError(w, http.StatusServiceUnavailable)
			return
		}
		page, err = h.nativeWorkloads.ListApplication(ctx, *request.Application)
	}
	if page.Candidates == nil {
		page.Candidates = []NativeWorkloadCandidate{}
	}
	if err != nil || ctx.Err() != nil || !page.valid(request.AfterProjectID, request.Application) {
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
	return c.readNativeWorkloads(ctx, nativeWorkloadCatalogRequest{AfterProjectID: afterProjectID})
}

// ReadApplicationWorkloads reads the challenge-bound candidate page for one application.
func (c *NativeWorkloadCatalogClient) ReadApplicationWorkloads(ctx context.Context, app NativeWorkloadApplication) (NativeWorkloadPage, error) {
	return c.readNativeWorkloads(ctx, nativeWorkloadCatalogRequest{Application: &app})
}

func (c *NativeWorkloadCatalogClient) readNativeWorkloads(ctx context.Context, request nativeWorkloadCatalogRequest) (NativeWorkloadPage, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	if !request.validScope() {
		return NativeWorkloadPage{}, vaultkv.ErrInvalid
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	request.Version, request.InstallationID = projectionAuthorityVersion, c.installation
	request.VaultProfileDigest, request.AttemptID = c.vaultProfileDigest, attempt.String()
	body, err := projectionAuthorityJSON(request)
	if err != nil {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply nativeWorkloadCatalogReply
	if err != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != request.Version || reply.AttemptID != request.AttemptID ||
		reply.RequestDigest != taggedSHA256(body) || ctx.Err() != nil || !reply.NativeWorkloadPage.valid(request.AfterProjectID, request.Application) {
		return NativeWorkloadPage{}, vaultkv.ErrUnavailable
	}
	return reply.NativeWorkloadPage, nil
}
