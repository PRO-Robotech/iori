// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/store"
)

type registryOwnerConfiguration struct {
	Version        int                        `json:"version"`
	Listen         ControllerListener         `json:"listen"`
	InstallationID string                     `json:"installationId"`
	RegistryID     string                     `json:"registryId"`
	CallerURI      string                     `json:"callerUri"`
	Timeout        Duration                   `json:"timeout"`
	Upstream       registryOwnerUpstream      `json:"upstream"`
	Profiles       map[string]PlatformProfile `json:"profiles"`
	EmptyScopes    bool                       `json:"emptyScopes,omitempty"`
	Scopes         []registryOwnerScope       `json:"scopes"`
	ProjectScopes  []registryOwnerProject     `json:"projectScopes,omitempty"`
	Attestations   []registryOwnerAttestation `json:"trustedBuildPolicies,omitempty"`

	ApplicationProfileID string `json:"applicationProfileId,omitempty"`
}

type registryOwnerAttestation struct {
	PolicyID                    string   `json:"policyId"`
	PolicyRevision              string   `json:"policyRevision"`
	SourceURI                   string   `json:"sourceUri"`
	BuilderID                   string   `json:"builderId"`
	BuildType                   string   `json:"buildType"`
	KeyID                       string   `json:"keyId"`
	PublicKeyFile               string   `json:"publicKeyFile"`
	PublicKeySHA256             string   `json:"publicKeySha256"`
	ExternalParametersFile      string   `json:"externalParametersFile"`
	ExternalParametersSHA256    string   `json:"externalParametersSha256"`
	UsableFor                   Duration `json:"usableFor"`
	RequirePlatformAttestations *bool    `json:"requirePlatformAttestations"`
	AttestationDir              string   `json:"attestationDir"`
}

type registryOwnerUpstream struct {
	Origin          string `json:"origin"`
	CAFile          string `json:"caFile"`
	Username        string `json:"username,omitempty"`
	PasswordFile    string `json:"passwordFile,omitempty"`
	BearerTokenFile string `json:"bearerTokenFile,omitempty"`
}

type registryOwnerScope struct {
	Environment  EnvironmentProfile `json:"environment"`
	Repositories []string           `json:"repositories"`
}

type registryOwnerProject struct {
	AccountID    string   `json:"accountId"`
	ProjectID    string   `json:"projectId"`
	ProfileID    string   `json:"profileId"`
	Repositories []string `json:"repositories"`
}

// OpenRegistryOwner loads the separate metadata owner's protected installation
// profile. The returned HTTPS server accepts only verified mTLS callers.
func OpenRegistryOwner(path string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted registry owner configuration")
	}
	defer clear(raw)
	var cfg registryOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "registry owner configuration"); err != nil {
		return nil, nil, err
	}
	if cfg.Version != 1 {
		return nil, nil, errors.New("registry owner configuration requires version 1")
	}
	if cfg.Timeout.Value() <= 0 {
		return nil, nil, errors.New("registry owner configuration requires a positive timeout")
	}
	materials := []string{path, cfg.Listen.CertificateFile, cfg.Listen.KeyFile, cfg.Listen.ClientCAFile}
	for _, policy := range cfg.Attestations {
		materials = append(materials, policy.PublicKeyFile, policy.ExternalParametersFile, policy.AttestationDir)
	}
	server, err := ownerListener(cfg.Listen, "registry owner", cfg.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	scopes := make(map[store.Address]registry.OwnerScope, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		env := scope.Environment
		address := store.Address{AccountID: env.AccountID, ProjectID: env.ProjectID,
			ApplicationID: env.ApplicationID, EnvironmentID: env.EnvironmentID}
		if _, duplicate := scopes[address]; duplicate {
			return nil, nil, errors.New("registry owner requires unique environment scopes")
		}
		scopes[address] = registry.OwnerScope{PlatformProfileID: env.ProfileID, Repositories: scope.Repositories}
	}
	projects := make(map[registry.OwnerProject]registry.OwnerScope, len(cfg.ProjectScopes))
	for _, scope := range cfg.ProjectScopes {
		project := registry.OwnerProject{AccountID: scope.AccountID, ProjectID: scope.ProjectID}
		if _, duplicate := projects[project]; duplicate {
			return nil, nil, errors.New("registry owner requires unique project scopes")
		}
		projects[project] = registry.OwnerScope{PlatformProfileID: scope.ProfileID, Repositories: scope.Repositories}
	}
	profiles := make(map[string]registry.PlatformProfile, len(cfg.Profiles))
	for id, profile := range cfg.Profiles {
		configured := registry.PlatformProfile{Platforms: profile.Platforms, TrustedBuildDigest: profile.TrustedBuildDigest}
		if profile.TrustedBuild != nil {
			configured.TrustedBuild = &registry.TrustedBuildPolicy{ID: profile.TrustedBuild.ID, Revision: profile.TrustedBuild.Revision}
		}
		profiles[id] = configured
	}
	attestations := make(map[registry.TrustedBuildPolicy]registry.OwnerAttestationPolicy, len(cfg.Attestations))
	for _, policy := range cfg.Attestations {
		id := registry.TrustedBuildPolicy{ID: policy.PolicyID, Revision: policy.PolicyRevision}
		if _, exists := attestations[id]; exists {
			return nil, nil, errors.New("registry owner has a duplicate trusted-build policy revision")
		}
		installed, err := policy.load()
		if err != nil {
			return nil, nil, err
		}
		attestations[id] = installed
	}
	for _, profile := range profiles {
		if profile.TrustedBuild != nil && attestations[*profile.TrustedBuild].ReadEnvelope == nil {
			return nil, nil, errors.New("registry owner requires installed attestations for each trusted-build profile")
		}
	}
	backend, err := cfg.Upstream.open(cfg.Timeout.Value(), materials...)
	if err != nil {
		return nil, nil, err
	}
	handler, err := registry.NewOwner(registry.OwnerConfig{
		InstallationID: cfg.InstallationID, CallerURI: cfg.CallerURI, RegistryID: cfg.RegistryID,
		Timeout: cfg.Timeout.Value(), Profiles: profiles, EmptyScopes: cfg.EmptyScopes,
		ApplicationProfileID: cfg.ApplicationProfileID,
		Environments:         scopes, Projects: projects, Attestations: attestations,
	}, backend)
	if err != nil {
		backend.Close()
		return nil, nil, err
	}
	server.Handler = handler
	return server, backend.Close, nil
}

func (p registryOwnerAttestation) load() (registry.OwnerAttestationPolicy, error) {
	if !validMaterialPath(p.AttestationDir) {
		return registry.OwnerAttestationPolicy{}, errors.New("registry owner requires an absolute trusted attestation directory")
	}
	if p.RequirePlatformAttestations == nil {
		return registry.OwnerAttestationPolicy{}, errors.New("registry owner requires an explicit platform attestation policy")
	}
	key, err := readMaterial(p.PublicKeyFile, ed25519.PublicKeySize, false)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return registry.OwnerAttestationPolicy{}, errors.New("registry owner requires a trusted Ed25519 public key file")
	}
	parameters, err := readMaterial(p.ExternalParametersFile, maxConfigSize, false)
	if err != nil {
		return registry.OwnerAttestationPolicy{}, errors.New("registry owner requires a trusted build parameters file")
	}
	keyDigest, parametersDigest := sha256.Sum256(key), sha256.Sum256(parameters)
	if hex.EncodeToString(keyDigest[:]) != p.PublicKeySHA256 || hex.EncodeToString(parametersDigest[:]) != p.ExternalParametersSHA256 {
		return registry.OwnerAttestationPolicy{}, errors.New("registry owner trusted-build materials do not match the pinned digests")
	}
	return registry.OwnerAttestationPolicy{
		AttestationPolicy: registry.AttestationPolicy{
			SourceURI: p.SourceURI, BuilderID: p.BuilderID, BuildType: p.BuildType, KeyID: p.KeyID, Key: ed25519.PublicKey(key),
			ExternalParameters: parameters, UsableFor: p.UsableFor.Value(), RequirePlatformAttestations: *p.RequirePlatformAttestations,
		},
		ReadEnvelope: func(ctx context.Context, repository, digest string) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			name := sha256.Sum256([]byte(repository + "@" + digest))
			return readMaterial(filepath.Join(p.AttestationDir, hex.EncodeToString(name[:])+".dsse.json"), registry.MaxAttestationBytes, false)
		},
	}, nil
}

func (upstream registryOwnerUpstream) validateBearerMaterial(materials ...string) error {
	path := upstream.BearerTokenFile
	if path == "" {
		return nil
	}
	if upstream.Username != "" || upstream.PasswordFile != "" {
		return errors.New("registry upstream requires a single authentication method")
	}
	if !validMaterialPath(path) || filepath.Dir(path) == string(filepath.Separator) || strings.HasPrefix(filepath.Base(path), "..") {
		return errors.New("registry upstream requires a valid projected bearer token path")
	}
	credential, _ := os.Stat(path)
	for _, other := range append([]string{upstream.CAFile}, materials...) {
		if other == "" {
			continue
		}
		other = filepath.Clean(other)
		separator := string(filepath.Separator)
		if path == other || strings.HasPrefix(path, other+separator) || strings.HasPrefix(other, path+separator) {
			return errors.New("registry upstream requires a separate projected bearer token file")
		}
		if credential != nil {
			if info, err := os.Stat(other); err == nil && os.SameFile(credential, info) {
				return errors.New("registry upstream requires a separate projected bearer token file")
			}
		}
	}
	return nil
}

func registryMaterialTLS(paths []string, peers ...MTLS) []string {
	for _, peer := range peers {
		paths = append(paths, peer.CertificateFile, peer.KeyFile, peer.CAFile)
	}
	return paths
}

func (upstream registryOwnerUpstream) open(timeout time.Duration, materials ...string) (*registry.OCIBackend, error) {
	if (upstream.Username == "") != (upstream.PasswordFile == "") {
		return nil, errors.New("registry upstream requires both a username and a password file")
	}
	if upstream.BearerTokenFile != "" && len(materials) == 0 {
		return nil, errors.New("registry upstream projected bearer token requires an isolated material profile")
	}
	if err := upstream.validateBearerMaterial(materials...); err != nil {
		return nil, err
	}
	ca, err := LoadRoots(upstream.CAFile)
	if err != nil {
		return nil, err
	}
	var password string
	if upstream.PasswordFile != "" {
		raw, err := readMaterial(upstream.PasswordFile, 4<<10, true)
		if err != nil {
			return nil, errors.New("could not read trusted registry upstream password")
		}
		defer clear(raw)
		value := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
		if len(value) == 0 || !utf8.Valid(value) || bytes.ContainsAny(value, "\x00\r\n") {
			return nil, errors.New("registry upstream password file must contain one nonempty value")
		}
		password = string(value)
	}
	cfg := registry.OCIConfig{
		Origin: upstream.Origin, RootCAs: ca, Timeout: timeout, Username: upstream.Username, Password: password,
	}
	if path := upstream.BearerTokenFile; path != "" {
		cfg.BearerToken = func(ctx context.Context) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			raw, err := readProjectedKubernetesToken(path, 16<<10)
			defer clear(raw)
			if err != nil {
				return "", errors.New("could not read the projected registry bearer token")
			}
			return string(raw), nil
		}
	}
	return registry.NewOCIBackend(cfg)
}
