// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// ProjectionAuthorityPath is served only on the private projector listener.
const ProjectionAuthorityPath = "/v1/read-vault-projection-candidate"

const (
	projectionAuthorityVersion  = 1
	projectionAuthorityEligible = "eligible"
	projectionAuthorityDenied   = "denied"
)

type ProjectionAuthorityHandlerConfig struct {
	CallerURIs             []string
	Projects               []RoleProject
	Timeout                time.Duration
	ReconcilerURIs         []string
	PendingEnrollments     []ProjectionIntentEnrollment
	PublishedEnrollments   []PublishedProjectionEnrollment
	ProjectEnrollments     []ProjectProjectionEnrollment
	HumanProjection        *HumanProjectionEnrollment
	WorkloadEnrollments    []RuntimeBindingEnrollment
	WorkloadTargets        WorkloadTargetReader
	WorkloadVaultNamespace string
	// ObserveUseDenial receives an opaque reference only for a fresh,
	// authenticated workload decision. The wire response stays generic.
	ObserveUseDenial func(string)

	// When enabled, every workload on this listener must match the current
	// selection in the Store and the installation's federation key audience.
	NativeWorkloadAudience    string
	NativeWorkloadEnrollments WorkloadEnrollmentReader
	NativeWorkloads           *NativeWorkloadRoutes
}

type projectionAuthorityHandler struct {
	federatedCaller        string
	authority              *ProjectionAuthority
	peers                  map[string]struct{}
	projects               map[RoleProject]struct{}
	timeout                time.Duration
	discovery              projectionDiscoveryAccess
	published              publishedProjectionAccess
	projectEnrollments     projectProjectionAccess
	projectReconcilers     map[string]struct{}
	humanProjection        *HumanProjectionEnrollment
	workloads              runtimeBindingAccess
	workloadTargets        WorkloadTargetReader
	workloadVaultNamespace string
	observeUseDenial       func(string)

	nativeWorkloadAudience    string
	nativeWorkloadEnrollments WorkloadEnrollmentReader
	nativeWorkloads           *NativeWorkloadRoutes
}

type projectionAuthorityRequest struct {
	Version int `json:"version"`
	ProjectionCandidateRequest
}

type projectionAuthorityReply struct {
	Version       int                  `json:"version"`
	AttemptID     string               `json:"attemptId"`
	RequestDigest string               `json:"requestDigest"`
	Result        string               `json:"result"`
	Candidate     *ProjectionCandidate `json:"candidate,omitempty"`
}

// NewProjectionAuthorityHandler serves canonical JSON over verified TLS 1.3
// for the pinned projector identities and installed Account and Project scopes.
// An explicit empty Projects list starts the listener with no authorized scope.
func NewProjectionAuthorityHandler(authority *ProjectionAuthority, cfg ProjectionAuthorityHandlerConfig) (http.Handler, error) {
	invalid := errors.New("invalid Vault projection authority listener configuration")
	nativeEnrollment := cfg.NativeWorkloadAudience != ""
	if authority == nil || !validScopeProfile(authority.profile) || cfg.Timeout <= 0 || cfg.Timeout > maxWindow ||
		len(cfg.CallerURIs) == 0 || cfg.Projects == nil ||
		nativeEnrollment != (cfg.NativeWorkloadEnrollments != nil) ||
		(nativeEnrollment && (!validNativeWorkloadAudience(cfg.NativeWorkloadAudience) || !protectedDependencies(cfg.NativeWorkloadEnrollments))) ||
		(cfg.WorkloadTargets != nil && !protectedDependencies(cfg.WorkloadTargets)) {
		return nil, invalid
	}
	peers := make(map[string]struct{}, len(cfg.CallerURIs))
	for _, peer := range cfg.CallerURIs {
		if _, exists := peers[peer]; exists || !ownerhttp.ValidPeerURI(peer) {
			return nil, invalid
		}
		peers[peer] = struct{}{}
	}
	projects := make(map[RoleProject]struct{}, len(cfg.Projects))
	for _, project := range cfg.Projects {
		if !jwsv1.ValidID(project.AccountID) || !jwsv1.ValidID(project.ProjectID) {
			return nil, invalid
		}
		if _, exists := projects[project]; exists {
			return nil, invalid
		}
		projects[project] = struct{}{}
	}
	// An explicit empty Project list retains the reconciler identities after
	// their last enrollment is removed.
	projectMode := cfg.ProjectEnrollments != nil
	staticDiscovery := len(cfg.PendingEnrollments) != 0 || len(cfg.PublishedEnrollments) != 0
	hasProjects := len(cfg.ProjectEnrollments) != 0
	hasPending := hasProjects || len(cfg.PendingEnrollments) != 0
	hasPublished := hasProjects || len(cfg.PublishedEnrollments) != 0
	if (projectMode && staticDiscovery) || (len(cfg.ReconcilerURIs) != 0) != (projectMode || staticDiscovery) ||
		(hasPending && !protectedDependencies(authority.pending)) || (hasPublished && !protectedDependencies(authority.published)) ||
		(hasProjects && !protectedDependencies(authority.projectInventory)) {
		return nil, invalid
	}
	reconcilers, ok := configuredProjectionReconcilers(peers, cfg.ReconcilerURIs)
	if !ok {
		return nil, invalid
	}
	projectEnrollments, ok := configuredProjectProjection(authority, reconcilers, projects, cfg.ProjectEnrollments)
	if !ok {
		return nil, invalid
	}
	var projectReconcilers map[string]struct{}
	if projectMode {
		projectReconcilers = reconcilers
	}
	discovery, ok := configuredProjectionDiscovery(authority, reconcilers, projects, cfg.PendingEnrollments)
	if !ok {
		return nil, invalid
	}
	published, ok := configuredPublishedProjection(authority, reconcilers, projects, cfg.PublishedEnrollments)
	if !ok {
		return nil, invalid
	}
	workloads, ok := configuredRuntimeBindings(peers, projects, cfg.WorkloadEnrollments, nativeEnrollment)
	if !ok {
		return nil, invalid
	}
	for _, reconciler := range cfg.ReconcilerURIs {
		if workloads[reconciler] != nil {
			return nil, invalid
		}
	}
	var humanProjection *HumanProjectionEnrollment
	if cfg.HumanProjection != nil {
		binding := *cfg.HumanProjection
		_, proofReconciles := reconcilers[binding.ProofCallerURI]
		if !configuredHumanProjection(authority, peers, binding) || proofReconciles || workloads[binding.CallerURI] != nil ||
			workloads[binding.ProofCallerURI] != nil {
			return nil, invalid
		}
		humanProjection = &binding
	}
	var nativeWorkloads *NativeWorkloadRoutes
	if cfg.NativeWorkloads != nil {
		routes := *cfg.NativeWorkloads
		if humanProjection != nil && (humanProjection.ProofCallerURI == routes.CallerURI ||
			humanProjection.CallerURI == routes.ProofCallerURI) {
			return nil, invalid
		}
		_, allowed := peers[routes.CallerURI]
		_, reconciles := reconcilers[routes.CallerURI]
		if !nativeEnrollment || !allowed || reconciles || workloads[routes.CallerURI] != nil ||
			!jwsv1.ValidID(routes.TargetID) || routes.List == nil || routes.Read == nil {
			return nil, invalid
		}
		if proof := routes.ProofCallerURI; proof != "" {
			_, allowed := peers[proof]
			_, reconciles := reconcilers[proof]
			if !allowed || proof == routes.CallerURI || reconciles || workloads[proof] != nil {
				return nil, invalid
			}
		}
		if runtime := routes.RuntimeCallerURI; runtime != "" {
			if _, reserved := peers[runtime]; reserved || !ownerhttp.ValidPeerURI(runtime) {
				return nil, invalid
			}
			peers[runtime] = struct{}{}
		} else if routes.ReadDatabaseTarget != nil {
			return nil, invalid
		}
		if (routes.JobTargetID == "") != (routes.ReadJobTarget == nil) ||
			(routes.ReadJobBindingTarget != nil && routes.JobTargetID != "native-jobs") ||
			(routes.JobTargetID != "" && (!jwsv1.ValidID(routes.JobTargetID) || routes.JobTargetID == routes.TargetID ||
				NativeJobTargetPeer(routes.RuntimeCallerURI, routes.ProofCallerURI) == "")) {
			return nil, invalid
		}
		if capture := routes.QualificationCallerURI; capture != "" {
			if _, reserved := peers[capture]; reserved || routes.ReadDatabaseTarget == nil || !ownerhttp.ValidPeerURI(capture) {
				return nil, invalid
			}
			peers[capture] = struct{}{}
		}
		nativeWorkloads = &routes
	}
	return &projectionAuthorityHandler{
		authority: authority, peers: peers, projects: projects, timeout: cfg.Timeout, discovery: discovery,
		published: published, projectEnrollments: projectEnrollments, projectReconcilers: projectReconcilers, humanProjection: humanProjection,
		workloads: workloads, nativeWorkloadAudience: cfg.NativeWorkloadAudience, nativeWorkloadEnrollments: cfg.NativeWorkloadEnrollments,
		workloadTargets: cfg.WorkloadTargets, workloadVaultNamespace: cfg.WorkloadVaultNamespace, nativeWorkloads: nativeWorkloads,
		observeUseDenial: cfg.ObserveUseDenial,
	}, nil
}

// FederatedProjectionPath is the complete set of projection reads for an
// authenticated ACL reconciler. It has no authority to obtain database credentials.
func FederatedProjectionPath(path string) bool {
	switch path {
	case ProjectionAuthorityPath, HumanProjectionPath, PendingProjectionPath, PublishedProjectionPath,
		NativeWorkloadCatalogPath, NativeWorkloadHistoryPath, RuntimeBindingPath, WorkloadTargetPath, JobTargetPath:
		return true
	}
	return false
}

// SplitFederatedProjectionReader moves a single enrolled reconciler off the
// certificate listener at startup. Only the Kaname-authenticated listener may
// invoke the returned reader. The two routes share the same scope checks.
func SplitFederatedProjectionReader(base http.Handler, caller string) (http.Handler, error) {
	h, ok := base.(*projectionAuthorityHandler)
	if !ok || caller == "" || h.nativeWorkloads == nil || h.nativeWorkloads.CallerURI != caller ||
		!h.isHumanReconciler(caller) || h.federatedCaller != "" {
		return nil, errors.New("federated projection requires the enrolled ACL reconciler")
	}
	if _, ok := h.peers[caller]; !ok {
		return nil, errors.New("missing ACL reader")
	}
	delete(h.peers, caller)
	reader := *h
	reader.federatedCaller = caller
	return &reader, nil
}

func (h *projectionAuthorityHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	peer := h.authenticatedPeer(r.TLS)
	if h.federatedCaller != "" {
		if _, ok := r.Context().Deadline(); !ok || !FederatedProjectionPath(r.URL.EscapedPath()) {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	}
	if peer == "" || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	path := r.URL.EscapedPath()
	if r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	native := h.isNativeWorkloadPeer(peer)
	targetReader := h.isWorkloadTargetReader(peer)
	jobReader := h.nativeWorkloads != nil && (peer == NativeJobTargetPeer(h.nativeWorkloads.RuntimeCallerURI, h.nativeWorkloads.ProofCallerURI) ||
		(native && h.nativeWorkloads.ReadJobBindingTarget != nil))
	qualification := h.nativeWorkloads != nil && peer == h.nativeWorkloads.QualificationCallerURI
	if (targetReader && path != WorkloadTargetPath && path != DatabaseTargetPath && path != JobTargetPath) || (qualification && path != DatabaseTargetPath) {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	humanReconciler := h.isHumanReconciler(peer)
	humanPath := humanReconciler && (path == HumanProjectionPath || path == PendingProjectionPath || path == PublishedProjectionPath)
	humanCandidate := path == ProjectionAuthorityPath && (humanReconciler || h.isHumanProofPeer(peer))
	if native && path != NativeWorkloadCatalogPath && path != NativeWorkloadHistoryPath && path != RuntimeBindingPath &&
		path != WorkloadTargetPath && !(jobReader && path == JobTargetPath) && !humanPath && !humanCandidate {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	if h.workloads[peer] != nil && path != RuntimeBindingPath && path != WorkloadTargetPath {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	dynamic := h.projectEnrollments[peer] != nil
	switch path {
	case ProjectionAuthorityPath:
	case HumanProjectionPath:
		if h.humanProjection == nil {
			http.NotFound(w, r)
			return
		}
		if !humanReconciler {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	case NativeWorkloadCatalogPath, NativeWorkloadHistoryPath:
		if h.nativeWorkloads == nil ||
			(path == NativeWorkloadHistoryPath && h.nativeWorkloads.History == nil && h.nativeWorkloads.ApplicationHistory == nil) {
			http.NotFound(w, r)
			return
		}
		if !native {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	case PendingProjectionPath:
		if len(h.discovery.peers) == 0 && h.projectReconcilers == nil && h.humanProjection == nil {
			http.NotFound(w, r)
			return
		}
		if _, allowed := h.discovery.peers[peer]; !allowed && !dynamic && !humanReconciler {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	case RuntimeBindingPath:
		if len(h.workloads) == 0 && h.nativeWorkloads == nil {
			http.NotFound(w, r)
			return
		}
		if !native && h.workloads[peer] == nil {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	case WorkloadTargetPath:
		if !native && !targetReader && h.workloadTargets == nil {
			http.NotFound(w, r)
			return
		}
		if !native && !targetReader && h.workloads[peer] == nil {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	case DatabaseTargetPath:
		if !targetReader && !qualification {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
		if h.nativeWorkloads.ReadDatabaseTarget == nil {
			http.NotFound(w, r)
			return
		}
	case JobTargetPath:
		if !jobReader {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
		if h.nativeWorkloads.ReadJobTarget == nil {
			http.NotFound(w, r)
			return
		}
	case PublishedProjectionPath:
		if len(h.published) == 0 && h.projectReconcilers == nil && h.humanProjection == nil {
			http.NotFound(w, r)
			return
		}
		if h.published[peer] == nil && !dynamic && !humanReconciler {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	case ProjectProjectionPath:
		if h.projectReconcilers == nil {
			http.NotFound(w, r)
			return
		}
		if !dynamic {
			projectionAuthorityError(w, http.StatusForbidden)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		projectionAuthorityError(w, http.StatusMethodNotAllowed)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 {
		projectionAuthorityError(w, http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(projectionAuthorityRequestLimit(path))))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			projectionAuthorityError(w, http.StatusRequestEntityTooLarge)
			return
		}
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	switch path {
	case HumanProjectionPath:
		h.serveHumanProjection(ctx, w, r.TLS, raw)
	case NativeWorkloadCatalogPath:
		h.serveNativeWorkloadCatalog(ctx, w, r.TLS, raw)
	case NativeWorkloadHistoryPath:
		h.serveNativeWorkloadHistory(ctx, w, r.TLS, raw)
	case PendingProjectionPath:
		h.servePendingCandidates(ctx, w, r.TLS, peer, raw)
	case RuntimeBindingPath:
		h.serveRuntimeBindings(ctx, w, r.TLS, peer, raw)
	case WorkloadTargetPath:
		h.serveWorkloadTarget(ctx, w, r.TLS, peer, raw)
	case DatabaseTargetPath:
		h.serveDatabaseTarget(ctx, w, r.TLS, raw)
	case JobTargetPath:
		h.serveJobTarget(ctx, w, r.TLS, raw)
	case PublishedProjectionPath:
		h.servePublishedVersions(ctx, w, r.TLS, peer, raw)
	case ProjectProjectionPath:
		h.serveProjectEnvironments(ctx, w, r.TLS, peer, raw)
	default:
		h.serveCandidate(ctx, w, r.TLS, peer, raw)
	}
}

func (h *projectionAuthorityHandler) serveCandidate(ctx context.Context, w http.ResponseWriter, tlsState *tls.ConnectionState, peer string, raw []byte) {
	var packet projectionAuthorityRequest
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != projectionAuthorityVersion {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if packet.InstallationID != h.authority.profile.InstallationID || packet.ProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	scope := packet.Scope
	var firstIntent projectionIntentReader
	if isHumanProjectionSubject(scope.SubjectID) && (h.isHumanReconciler(peer) || h.isHumanProofPeer(peer)) {
		enrollment := ProjectionIntentEnrollment{
			AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
			EnvironmentID: scope.EnvironmentID, SubjectID: scope.SubjectID, PrimaryClientID: h.authority.vaultClients[scope.ClientID],
		}
		if isScopeMutation(scope.Purpose) && h.allowsHumanProjectionScope(enrollment) {
			if _, valid := packet.grantSelector(); valid {
				firstIntent = h.authority.humanProjectionIntentReader(enrollment)
			}
		}
		if firstIntent == nil && !h.authorizeHumanProjection(ctx, w, enrollment) {
			return
		}
	} else if !h.allowsCandidate(peer, scope) {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	candidate, err := h.authority.readCandidate(ctx, packet.ProjectionCandidateRequest, firstIntent)
	if errors.Is(err, store.ErrVaultHumanProjectionScopeNotEnrolled) {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	if errors.Is(err, vaultkv.ErrInvalid) {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if err != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	reply := projectionAuthorityReply{Version: packet.Version, AttemptID: packet.AttemptID,
		RequestDigest: taggedSHA256(raw), Result: projectionAuthorityDenied, Candidate: candidate}
	if candidate != nil {
		reply.Result = projectionAuthorityEligible
	}
	h.writeReply(ctx, w, tlsState, reply, maxRoleOwnerResponse)
}

func (h *projectionAuthorityHandler) allowsCandidate(peer string, selector ProjectionCandidateSelector) bool {
	project := RoleProject{AccountID: selector.AccountID, ProjectID: selector.ProjectID}
	if _, installed := h.projects[project]; !installed || h.isNativeWorkloadPeer(peer) {
		return false
	}
	if _, scoped := h.projectReconcilers[peer]; !scoped {
		return !h.isHumanReconciler(peer)
	}
	_, allowed := h.projectEnrollments[peer][ProjectProjectionScope{AccountID: selector.AccountID, ProjectID: selector.ProjectID,
		SubjectID: selector.SubjectID, PrimaryClientID: h.authority.vaultClients[selector.ClientID]}]
	return allowed
}

func (h *projectionAuthorityHandler) writeReply(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, reply any, limit int) {
	body, err := projectionAuthorityJSON(reply)
	if err != nil || len(body) > limit || ctx.Err() != nil || h.authenticatedPeer(state) == "" {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (h *projectionAuthorityHandler) authenticatedPeer(state *tls.ConnectionState) string {
	if h.federatedCaller != "" {
		if state == nil || state.Version < tls.VersionTLS13 || len(state.PeerCertificates) != 0 {
			return ""
		}
		return h.federatedCaller
	}
	if state == nil || state.Version < tls.VersionTLS13 || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return ""
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return ""
	}
	peer := leaf.URIs[0].String()
	if _, allowed := h.peers[peer]; allowed && ownerhttp.MatchesPeerURI(leaf, peer) {
		return peer
	}
	return ""
}

func projectionAuthorityError(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}

// ProjectionAuthorityClient reads a candidate over the pinned private mTLS
// endpoint. The projector still has to verify its own applied ACL separately.
type ProjectionAuthorityClient struct {
	client *ownerhttp.Client
}

func NewProjectionAuthorityClient(cfg ownerhttp.Config) (*ProjectionAuthorityClient, error) {
	client, err := newProjectionAuthorityTransport(cfg, ProjectionAuthorityPath, maxRoleOwnerResponse)
	if err != nil {
		return nil, err
	}
	return &ProjectionAuthorityClient{client: client}, nil
}

func newProjectionAuthorityTransport(cfg ownerhttp.Config, path string, responseLimit int) (*ownerhttp.Client, error) {
	if cfg.Timeout < 0 || cfg.Timeout > maxWindow {
		return nil, vaultkv.ErrInvalid
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = maxWindow
	}
	cfg.Path, cfg.MinTLSVersion = path, tls.VersionTLS13
	cfg.RequestLimit, cfg.ResponseLimit = projectionAuthorityRequestLimit(path), responseLimit
	return ownerhttp.New(cfg)
}

func projectionAuthorityRequestLimit(path string) int {
	switch path {
	case NativeWorkloadCatalogPath, NativeWorkloadHistoryPath:
		return maxNativeWorkloadCatalogRequest
	case RuntimeBindingPath:
		return maxRuntimeBindingRequest
	case DatabaseTargetPath, WorkloadTargetPath, JobTargetPath:
		return maxWorkloadTargetRequest
	default:
		return maxRoleOwnerRequest
	}
}

// ReadCandidate returns nil without error only for an explicit negative
// response bound to the exact request.
func (c *ProjectionAuthorityClient) ReadCandidate(ctx context.Context, input ProjectionCandidateRequest) (*ProjectionCandidate, error) {
	if c == nil || c.client == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request, valid := input.grantSelector()
	if !valid {
		return nil, vaultkv.ErrInvalid
	}
	body, err := projectionAuthorityJSON(projectionAuthorityRequest{Version: projectionAuthorityVersion, ProjectionCandidateRequest: input})
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := c.client.Post(ctx, body)
	var reply projectionAuthorityReply
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != projectionAuthorityVersion ||
		reply.AttemptID != input.AttemptID || reply.RequestDigest != taggedSHA256(body) {
		return nil, vaultkv.ErrUnavailable
	}
	if reply.Result == projectionAuthorityDenied && reply.Candidate == nil {
		return nil, nil
	}
	if candidate := reply.Candidate; reply.Result == projectionAuthorityEligible && candidate != nil &&
		candidate.Scope == input.Scope && candidate.valid(request) {
		return candidate, nil
	}
	return nil, vaultkv.ErrUnavailable
}

func (c *ProjectionCandidate) valid(request vaultkv.GrantRequest) bool {
	expected, versionOK := protectedVersion(c.ExpectedVersion)
	_, sourceOK := projectionRegistrationSource(c.RegistrationSourceVersion)
	if !versionOK || !sourceOK || c.Operation != request.Operation || !sha256Tag.MatchString(c.ScopeDigest) {
		return false
	}
	digest := strings.TrimPrefix(c.ScopeDigest, "sha256:")
	if c.Role != "iori-direct-r1-"+digest || c.Policy != "iori-direct-p1-"+digest {
		return false
	}
	request.Access.ExpectedVersion, request.MarkerDigest = expected, c.MarkerDigest
	if scopeMutations[request.Access.RPC].Action == "delete" {
		request.Target.RetireOperationID = request.Access.IntentID
	}
	if _, ok := scopeAuthorizations(request); !ok {
		return false
	}
	var kv vaultkv.Client
	path, err := kv.Path(request.Target)
	if err != nil || path != c.VaultPath {
		return false
	}
	relative, ok := scopeACL(request, "", path)
	mount, match := strings.CutSuffix(c.ACL.Path, relative.Path)
	if !ok || !match || mount == "" || c.ACL.Capability != relative.Capability {
		return false
	}
	aclDigest, err := digestScopeObject(c.ACL)
	return err == nil && aclDigest == c.ACLDigest
}

func projectionAuthorityJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}
