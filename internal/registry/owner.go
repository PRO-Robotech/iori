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
	Environments   map[store.Address]OwnerScope
}

// OwnerScope permits only the named profile and exact repository paths for an environment.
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
}

type manifestOwner struct {
	installationID string
	callerURI      string
	registryID     string
	timeout        time.Duration
	environments   map[wireAddress]ownerScope
	backend        ownerBackend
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
		cfg.Timeout <= 0 || len(cfg.Profiles) == 0 || len(cfg.Environments) == 0 {
		return nil, errors.New("manifest owner requires an installation, caller URI, registry ID, timeout, profiles and environment scopes")
	}
	profiles := make(map[string]PlatformProfile, len(cfg.Profiles))
	for id, profile := range cfg.Profiles {
		platforms, valid := normalizePlatforms(profile.Platforms)
		if !wireID.MatchString(id) || !valid {
			return nil, errors.New("manifest owner has an invalid platform profile")
		}
		if profile.TrustedBuild != nil {
			policy := *profile.TrustedBuild
			if !wireID.MatchString(policy.ID) || !wireID.MatchString(policy.Revision) {
				return nil, errors.New("manifest owner has an invalid trusted-build policy")
			}
			profile.TrustedBuild = &policy
		}
		profile.Platforms = platforms
		profiles[id] = profile
	}
	owner := &manifestOwner{
		installationID: cfg.InstallationID, callerURI: cfg.CallerURI, registryID: cfg.RegistryID,
		timeout: cfg.Timeout, environments: make(map[wireAddress]ownerScope, len(cfg.Environments)), backend: backend,
	}
	registryHost := backend.Host()
	for address, scope := range cfg.Environments {
		profile, known := profiles[scope.PlatformProfileID]
		wire := addressFromStore(address)
		if !wire.valid() || !known || len(scope.Repositories) == 0 {
			return nil, errors.New("manifest owner has an invalid environment scope")
		}
		repositories := make(map[string]struct{}, len(scope.Repositories))
		for _, repository := range scope.Repositories {
			image, err := spec.ParseImage(registryHost + "/" + repository + "@sha256:" + strings.Repeat("0", 64))
			if err != nil || image.Registry != registryHost || image.Repository != repository {
				return nil, errors.New("manifest owner scope requires exact OCI repository paths")
			}
			if _, duplicate := repositories[repository]; duplicate {
				return nil, errors.New("manifest owner scope repeats a repository path")
			}
			repositories[repository] = struct{}{}
		}
		owner.environments[wire] = ownerScope{profileID: scope.PlatformProfileID, profile: profile, repositories: repositories}
	}
	return owner, nil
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
	scope, known := o.environments[request.Address]
	if request.InstallationID != o.installationID || request.RegistryID != o.registryID ||
		!known || request.PlatformProfileID != scope.profileID || !scope.allows(request.Items) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// Trusted-build policy requires an independently verified attestation.
	if scope.profile.TrustedBuild != nil {
		http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), o.timeout)
	defer cancel()
	started := time.Now()
	results := make([]manifestResult, 0, len(request.Items))
	for _, item := range request.Items {
		if ctx.Err() != nil {
			http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
			return
		}
		result := o.backend.Check(ctx, item, scope.profile)
		if ctx.Err() != nil || result.ItemID != item.ItemID || (result.Result != ociConfirmed && result.Result != ociMismatch) {
			http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
			return
		}
		results = append(results, result)
	}
	reply := manifestReply{
		Version: request.Version, RequestID: request.RequestID, InstallationID: request.InstallationID,
		Address: request.Address, RegistryID: request.RegistryID, PlatformProfileID: request.PlatformProfileID, Results: results,
	}
	if _, err := validateReply(request, reply, scope.profile, make(map[string]bool), started, time.Now()); err != nil || ctx.Err() != nil {
		http.Error(w, "manifest authority unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func (s ownerScope) allows(items []manifestItem) bool {
	for _, item := range items {
		if _, ok := s.repositories[item.Repository]; !ok {
			return false
		}
	}
	return true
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
		"accountId", "projectId", "applicationId", "environmentId", "itemId", "componentId", "repository",
		"digest", "command", "args", "values":
		return true
	default:
		return false
	}
}
