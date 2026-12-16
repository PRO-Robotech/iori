// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

// OwnerConfig binds the OCI reader to one installation, mTLS caller and registry.
type OwnerConfig struct {
	InstallationID string
	CallerURI      string
	RegistryID     string
	Timeout        time.Duration
	Profiles       map[string]PlatformProfile
	EmptyScopes    bool
	Environments   map[store.Address]OwnerScope
	Projects       map[OwnerProject]OwnerScope
	Attestations   map[TrustedBuildPolicy]OwnerAttestationPolicy

	// ApplicationProfileID enables the canonical application repository namespace.
	ApplicationProfileID string
}

// OwnerAttestationPolicy binds the installed policy to its detached evidence source.
type OwnerAttestationPolicy struct {
	AttestationPolicy
	ReadEnvelope func(context.Context, string, string) ([]byte, error)
}

// OwnerProject identifies the account and project whose environments may use a scope.
type OwnerProject struct {
	AccountID string
	ProjectID string
}

// OwnerScope permits only the named profile and exact repository paths.
type OwnerScope struct {
	PlatformProfileID string
	Repositories      []string
}

type ownerBackend interface {
	Host() string
	Check(context.Context, manifestItem, PlatformProfile) manifestResult
}

type ownerScope struct {
	profileID    string
	profile      PlatformProfile
	repositories map[string]struct{}
	attestation  *ownerAttestation
}

type ownerAttestation struct {
	verifier                    *AttestationVerifier
	policyDigest                string
	readEnvelope                func(context.Context, string, string) ([]byte, error)
	usableFor                   time.Duration
	requirePlatformAttestations bool
}

type manifestOwner struct {
	installationID string
	callerURI      string
	registryID     string
	timeout        time.Duration
	environments   map[wireAddress]ownerScope
	projects       map[OwnerProject]ownerScope
	backend        ownerBackend

	applicationScope ownerScope
}

// NewOwner constructs the read-only CheckManifest HTTP handler. The server must
// verify client certificates against the installation's trusted client CA.
func NewOwner(cfg OwnerConfig, backend *OCIBackend) (http.Handler, error) {
	if backend == nil {
		return nil, errors.New("manifest owner requires an OCI backend")
	}
	return newManifestOwner(cfg, backend)
}

func newManifestOwner(cfg OwnerConfig, backend ownerBackend) (*manifestOwner, error) {
	if !wireID.MatchString(cfg.InstallationID) || !wireID.MatchString(cfg.RegistryID) || !ownerhttp.ValidPeerURI(cfg.CallerURI) ||
		cfg.Timeout <= 0 || len(cfg.Profiles) == 0 {
		return nil, errors.New("manifest owner requires an installation, caller URI, registry ID, timeout and profiles")
	}
	hasScopes := len(cfg.Environments) > 0 || len(cfg.Projects) > 0 || cfg.ApplicationProfileID != ""
	if cfg.EmptyScopes == hasScopes {
		return nil, errors.New("manifest owner requires scopes, applicationProfileId, or explicit emptyScopes without either")
	}
	profiles := make(map[string]PlatformProfile, len(cfg.Profiles))
	for id, profile := range cfg.Profiles {
		platforms, valid := normalizePlatforms(profile.Platforms)
		if !wireID.MatchString(id) || !valid {
			return nil, errors.New("manifest owner has an invalid platform profile")
		}
		if !validTrustedBuildProfile(profile.TrustedBuild, profile.TrustedBuildDigest) {
			return nil, errors.New("manifest owner has an invalid trusted-build policy")
		}
		if profile.TrustedBuild != nil {
			policy := *profile.TrustedBuild
			profile.TrustedBuild = &policy
		}
		profile.Platforms = platforms
		profiles[id] = profile
	}
	attestations := make(map[TrustedBuildPolicy]*ownerAttestation, len(cfg.Attestations))
	for id, installed := range cfg.Attestations {
		if !wireID.MatchString(id.ID) || !wireID.MatchString(id.Revision) || installed.ReadEnvelope == nil || installed.UsableFor <= 0 {
			return nil, errors.New("manifest owner has an incomplete installed attestation policy")
		}
		verifier, err := NewAttestationVerifier(installed.AttestationPolicy)
		if err != nil {
			return nil, err
		}
		digest, err := verifier.policyDigest(id, installed.UsableFor, installed.RequirePlatformAttestations)
		if err != nil {
			return nil, err
		}
		attestations[id] = &ownerAttestation{verifier: verifier, policyDigest: digest, readEnvelope: installed.ReadEnvelope,
			usableFor: installed.UsableFor, requirePlatformAttestations: installed.RequirePlatformAttestations}
	}
	owner := &manifestOwner{
		installationID: cfg.InstallationID, callerURI: cfg.CallerURI, registryID: cfg.RegistryID,
		timeout: cfg.Timeout, backend: backend,
		environments: make(map[wireAddress]ownerScope, len(cfg.Environments)),
		projects:     make(map[OwnerProject]ownerScope, len(cfg.Projects)),
	}
	if cfg.ApplicationProfileID != "" {
		scope, err := resolveOwnerProfile(cfg.ApplicationProfileID, profiles, attestations)
		if err != nil {
			return nil, err
		}
		owner.applicationScope = scope
	}
	registryHost := backend.Host()
	for project, scope := range cfg.Projects {
		if !resourceID.MatchString(project.AccountID) || !resourceID.MatchString(project.ProjectID) {
			return nil, errors.New("manifest owner has an invalid project scope address")
		}
		resolved, err := resolveOwnerScope(scope, registryHost, profiles, attestations)
		if err != nil {
			return nil, err
		}
		owner.projects[project] = resolved
	}
	for address, scope := range cfg.Environments {
		wire := addressFromStore(address)
		if !wire.valid() {
			return nil, errors.New("manifest owner has an invalid environment scope address")
		}
		if _, overlap := owner.projects[wire.project()]; overlap {
			return nil, errors.New("manifest owner environment scope overlaps a project scope")
		}
		resolved, err := resolveOwnerScope(scope, registryHost, profiles, attestations)
		if err != nil {
			return nil, err
		}
		owner.environments[wire] = resolved
	}
	return owner, nil
}

func resolveOwnerScope(scope OwnerScope, registryHost string, profiles map[string]PlatformProfile,
	attestations map[TrustedBuildPolicy]*ownerAttestation) (ownerScope, error) {
	resolved, err := resolveOwnerProfile(scope.PlatformProfileID, profiles, attestations)
	if err != nil {
		return ownerScope{}, err
	}
	if len(scope.Repositories) == 0 {
		return ownerScope{}, errors.New("manifest owner scope requires repositories")
	}
	resolved.repositories = make(map[string]struct{}, len(scope.Repositories))
	for _, repository := range scope.Repositories {
		if IsApplicationRepository(repository) {
			return ownerScope{}, errors.New("manifest owner reserves iori/apps/ for application repositories")
		}
		image, err := spec.ParseImage(registryHost + "/" + repository + "@sha256:" + strings.Repeat("0", 64))
		if err != nil || image.Registry != registryHost || image.Repository != repository {
			return ownerScope{}, errors.New("manifest owner scope requires exact OCI repository paths")
		}
		if _, duplicate := resolved.repositories[repository]; duplicate {
			return ownerScope{}, errors.New("manifest owner scope repeats a repository path")
		}
		resolved.repositories[repository] = struct{}{}
	}
	return resolved, nil
}

func resolveOwnerProfile(profileID string, profiles map[string]PlatformProfile,
	attestations map[TrustedBuildPolicy]*ownerAttestation) (ownerScope, error) {
	profile, known := profiles[profileID]
	if !known {
		return ownerScope{}, errors.New("manifest owner scope requires a known platform profile")
	}
	resolved := ownerScope{profileID: profileID, profile: profile}
	if profile.TrustedBuild != nil {
		resolved.attestation = attestations[*profile.TrustedBuild]
		if profile.TrustedBuildDigest != "" && (resolved.attestation == nil ||
			profile.TrustedBuildDigest != resolved.attestation.policyDigest) {
			return ownerScope{}, errors.New("manifest owner trusted-build materials differ from the pinned policy digest")
		}
	}
	return resolved, nil
}

func (a wireAddress) project() OwnerProject {
	return OwnerProject{AccountID: a.AccountID, ProjectID: a.ProjectID}
}

// requestScope authorizes every reference before the owner performs any OCI
// reads. All references in a batch must resolve to the same installed profile.
func (o *manifestOwner) requestScope(request manifestRequest) (ownerScope, bool) {
	configured, found := o.environments[request.Address]
	if !found {
		configured = o.projects[request.Address.project()]
	}
	applicationRepository, valid := ApplicationRepository(store.Address(request.Address))
	var selected ownerScope
	for _, item := range request.Items {
		selected = configured
		if IsApplicationRepository(item.Repository) {
			if !valid || item.Repository != applicationRepository {
				return ownerScope{}, false
			}
			selected = o.applicationScope
		} else if _, allowed := configured.repositories[item.Repository]; !allowed {
			return ownerScope{}, false
		}
		if selected.profileID != request.PlatformProfileID {
			return ownerScope{}, false
		}
	}
	return selected, true
}

func (o *manifestOwner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != checkManifestPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !authorizedOwnerCaller(r.TLS, o.callerURI) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 || (hasCharset && !strings.EqualFold(charset, "utf-8")) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid manifest request", http.StatusBadRequest)
		return
	}
	request, valid := decodeOwnerRequest(raw)
	if !valid || !validOwnerRequest(request) {
		http.Error(w, "invalid manifest request", http.StatusBadRequest)
		return
	}
	scope, allowed := o.requestScope(request)
	if request.InstallationID != o.installationID || request.RegistryID != o.registryID || !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !sameTrustedBuild(request.TrustedBuild, scope.profile.TrustedBuild) ||
		request.TrustedBuildDigest != scope.profile.TrustedBuildDigest ||
		(scope.profile.TrustedBuild != nil && scope.attestation == nil) {
		http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), o.timeout)
	defer cancel()
	started := time.Now()
	results := make([]manifestResult, 0, len(request.Items))
	platforms := scope.profile
	platforms.TrustedBuild = nil
	platforms.TrustedBuildDigest = ""
	for _, item := range request.Items {
		if ctx.Err() != nil {
			http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
			return
		}
		result := o.backend.Check(ctx, item, platforms)
		if result.Result == ociConfirmed && scope.attestation != nil {
			result = scope.attestation.check(ctx, *scope.profile.TrustedBuild, o.backend.Host()+"/"+item.Repository, item, result)
		}
		if ctx.Err() != nil || result.ItemID != item.ItemID || (result.Result != ociConfirmed && result.Result != ociMismatch) {
			http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
			return
		}
		results = append(results, result)
	}
	reply := manifestReply{
		Version: request.Version, RequestID: request.RequestID, InstallationID: request.InstallationID,
		Address: request.Address, RegistryID: request.RegistryID, PlatformProfileID: request.PlatformProfileID,
		TrustedBuild: scope.profile.TrustedBuild, TrustedBuildDigest: scope.profile.TrustedBuildDigest, Results: results,
	}
	if _, err := validateReply(request, reply, scope.profile, make(map[string]bool), started, time.Now(), nil); err != nil || ctx.Err() != nil {
		http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func (a *ownerAttestation) check(ctx context.Context, policy TrustedBuildPolicy, repository string, item manifestItem, result manifestResult) manifestResult {
	negative := func(reason string) manifestResult { return manifestResult{ItemID: item.ItemID, Result: reason} }
	primary, outcome := a.attestation(ctx, repository, item.Digest)
	if outcome != ociConfirmed {
		return negative(outcome)
	}
	if a.requirePlatformAttestations {
		verified := map[string]bool{item.Digest: true}
		for _, platform := range result.Platforms {
			if verified[platform.ManifestDigest] {
				continue
			}
			if _, outcome := a.attestation(ctx, repository, platform.ManifestDigest); outcome != ociConfirmed {
				return negative(outcome)
			}
			verified[platform.ManifestDigest] = true
		}
	}
	now := time.Now().UTC()
	measuredAt := now.Format(wireTimeLayout)
	result.MeasuredAt = &measuredAt
	result.Provenance = &provenance{
		PolicyID: policy.ID, PolicyRevision: policy.Revision, SubjectDigest: item.Digest, Outcome: "verified",
		EvaluatedAt: measuredAt, AttestationDigest: primary, UsableUntil: now.Add(a.usableFor).Format(wireTimeLayout),
	}
	return result
}

func (a *ownerAttestation) attestation(ctx context.Context, repository, digest string) (string, string) {
	if ctx.Err() != nil || !digestPattern.MatchString(digest) {
		return "", ociUnavailable
	}
	raw, err := a.readEnvelope(ctx, repository, digest)
	if err != nil || ctx.Err() != nil {
		return "", ociUnavailable
	}
	attestation, ok := a.verifier.Verify(raw, repository, digest)
	if !ok {
		return "", ociMismatch
	}
	return attestation, ociConfirmed
}

func authorizedOwnerCaller(state *tls.ConnectionState, want string) bool {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || len(state.PeerCertificates) == 0 {
		return false
	}
	leaf := state.VerifiedChains[0][0]
	return leaf != nil && leaf.Equal(state.PeerCertificates[0]) && ownerhttp.MatchesPeerURI(leaf, want)
}

func validOwnerRequest(request manifestRequest) bool {
	if request.Version != 1 || !wireID.MatchString(request.RequestID) || !wireID.MatchString(request.InstallationID) ||
		!wireID.MatchString(request.RegistryID) || !wireID.MatchString(request.PlatformProfileID) || !request.Address.valid() ||
		len(request.Items) == 0 || len(request.Items) > maxItems {
		return false
	}
	if !validTrustedBuildProfile(request.TrustedBuild, request.TrustedBuildDigest) {
		return false
	}
	items := make(map[string]struct{}, len(request.Items))
	components := make(map[string]struct{}, len(request.Items))
	for _, item := range request.Items {
		if !wireID.MatchString(item.ItemID) || !wireID.MatchString(item.ComponentID) || !digestPattern.MatchString(item.Digest) ||
			!validOwnerLaunchValues(item.Command, true) || !validOwnerLaunchValues(item.Args, false) {
			return false
		}
		_, duplicateItem := items[item.ItemID]
		_, duplicateComponent := components[item.ComponentID]
		if duplicateItem || duplicateComponent {
			return false
		}
		items[item.ItemID] = struct{}{}
		components[item.ComponentID] = struct{}{}
	}
	return true
}

func validOwnerLaunchValues(values *stringValues, requireValue bool) bool {
	if values == nil {
		return true
	}
	if values.Values == nil || len(values.Values) > maxLaunchValues || (requireValue && len(values.Values) == 0) {
		return false
	}
	for _, value := range values.Values {
		if len(value) > maxLaunchBytes || utf8.RuneCountInString(value) > 1024 || strings.ContainsRune(value, 0) {
			return false
		}
	}
	return true
}

func decodeOwnerRequest(raw []byte) (manifestRequest, bool) {
	var request manifestRequest
	if !utf8.Valid(raw) {
		return request, false
	}
	lexical := json.NewDecoder(bytes.NewReader(raw))
	lexical.UseNumber()
	if !scanOwnerRequestJSON(lexical, 0) {
		return request, false
	}
	if _, err := lexical.Token(); err != io.EOF {
		return request, false
	}
	typed := json.NewDecoder(bytes.NewReader(raw))
	typed.DisallowUnknownFields()
	if err := typed.Decode(&request); err != nil {
		return manifestRequest{}, false
	}
	return request, true
}

// The typed decoder checks field placement and types. The lexical pass also
// rejects duplicates, nulls and the alternate case spellings it accepts.
func scanOwnerRequestJSON(decoder *json.Decoder, depth int) bool {
	if depth > 7 {
		return false
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			name, isString := key.(string)
			if err != nil || !isString || !recognizedOwnerRequestKey(name) || seen[name] || !scanOwnerRequestJSON(decoder, depth+1) {
				return false
			}
			seen[name] = true
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for decoder.More() {
			if !scanOwnerRequestJSON(decoder, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}

func recognizedOwnerRequestKey(key string) bool {
	switch key {
	case "version", "requestId", "installationId", "address", "registryId", "platformProfileId", "items",
		"trustedBuild", "trustedBuildDigest", "policyId", "policyRevision",
		"accountId", "projectId", "applicationId", "environmentId", "itemId", "componentId", "repository",
		"digest", "command", "args", "values":
		return true
	default:
		return false
	}
}
