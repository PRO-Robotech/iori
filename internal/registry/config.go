// Package registry verifies scoped OCI manifest decisions from configured owners.
package registry

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const checkManifestPath = "/v1/check-manifest"

var (
	wireID       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	resourceID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	platformPart = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

type Config struct {
	InstallationID string
	Timeout        time.Duration
	// Registries is keyed by the normalized registry host and optional port in image references.
	Registries map[string]RegistryConfig
	// Profiles is keyed by the platformProfileId recognized by the registry owner.
	Profiles            map[string]PlatformProfile
	DefaultProfileID    string
	EnvironmentProfiles map[store.Address]string
}

type RegistryConfig struct {
	ID        string
	Endpoint  string
	PeerURI   string
	TLSConfig *tls.Config
}

type PlatformProfile struct {
	// Platforms is the exact set of os/architecture[/variant] values persisted for the environment.
	Platforms          []string
	TrustedBuild       *TrustedBuildPolicy
	TrustedBuildDigest string
}

type TrustedBuildPolicy struct {
	ID       string `json:"policyId"`
	Revision string `json:"policyRevision"`
}

type Client struct {
	installationID      string
	timeout             time.Duration
	registries          map[string]registryOwner
	profiles            map[string]PlatformProfile
	defaultProfileID    string
	environmentProfiles map[store.Address]string
}

type registryOwner struct {
	id       string
	endpoint string
	http     *http.Client
	pinned   *ownerhttp.Client
}

func New(cfg Config) (*Client, error) {
	if !wireID.MatchString(cfg.InstallationID) || cfg.Timeout <= 0 || len(cfg.Registries) == 0 || len(cfg.Profiles) == 0 {
		return nil, errors.New("manifest authority requires an installation, timeout, registries and profiles")
	}
	client := &Client{
		installationID:      cfg.InstallationID,
		timeout:             cfg.Timeout,
		registries:          make(map[string]registryOwner, len(cfg.Registries)),
		profiles:            make(map[string]PlatformProfile, len(cfg.Profiles)),
		defaultProfileID:    cfg.DefaultProfileID,
		environmentProfiles: make(map[store.Address]string, len(cfg.EnvironmentProfiles)),
	}
	registryIDs := make(map[string]struct{}, len(cfg.Registries))
	for host, registry := range cfg.Registries {
		if _, duplicate := registryIDs[registry.ID]; duplicate {
			return nil, errors.New("manifest authority requires distinct registry IDs")
		}
		registryIDs[registry.ID] = struct{}{}
		owner, err := newRegistryOwner(host, registry, cfg.Timeout)
		if err != nil {
			return nil, err
		}
		client.registries[host] = owner
	}
	for id, profile := range cfg.Profiles {
		platforms, valid := normalizePlatforms(profile.Platforms)
		if !wireID.MatchString(id) || !valid {
			return nil, errors.New("manifest authority has an invalid platform profile")
		}
		if !validTrustedBuildProfile(profile.TrustedBuild, profile.TrustedBuildDigest) {
			return nil, errors.New("manifest authority has an invalid trusted-build policy")
		}
		if profile.TrustedBuild != nil {
			policy := *profile.TrustedBuild
			profile.TrustedBuild = &policy
		}
		profile.Platforms = platforms
		client.profiles[id] = profile
	}
	if cfg.DefaultProfileID == "" && len(cfg.EnvironmentProfiles) == 0 {
		return nil, errors.New("manifest authority requires a default or exact environment profile")
	}
	if _, known := client.profiles[cfg.DefaultProfileID]; cfg.DefaultProfileID != "" && !known {
		return nil, errors.New("manifest authority default profile is unknown")
	}
	for address, id := range cfg.EnvironmentProfiles {
		if _, known := client.profiles[id]; !known || !addressFromStore(address).valid() {
			return nil, errors.New("manifest authority has an invalid environment profile mapping")
		}
		client.environmentProfiles[address] = id
	}
	return client, nil
}

func validTrustedBuildProfile(policy *TrustedBuildPolicy, digest string) bool {
	if policy == nil {
		return digest == ""
	}
	return wireID.MatchString(policy.ID) && wireID.MatchString(policy.Revision) &&
		(digest == "" || digestPattern.MatchString(digest))
}

func newRegistryOwner(host string, cfg RegistryConfig, timeout time.Duration) (registryOwner, error) {
	image, err := spec.ParseImage(host + "/repository@sha256:" + strings.Repeat("0", 64))
	if err != nil || image.Registry != host || !wireID.MatchString(cfg.ID) {
		return registryOwner{}, errors.New("manifest authority has an invalid registry host or ID")
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.EscapedPath() != checkManifestPath || endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return registryOwner{}, errors.New("manifest authority requires a configured HTTPS CheckManifest endpoint")
	}
	if cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify ||
		(len(cfg.TLSConfig.Certificates) == 0 && cfg.TLSConfig.GetClientCertificate == nil) {
		return registryOwner{}, errors.New("manifest authority requires a client certificate and verified server TLS")
	}
	if cfg.PeerURI != "" {
		if len(cfg.TLSConfig.Certificates) != 1 {
			return registryOwner{}, errors.New("pinned manifest authority requires one installed client identity")
		}
		client, err := ownerhttp.New(ownerhttp.Config{
			Origin: endpoint.Scheme + "://" + endpoint.Host, Path: checkManifestPath, PeerURI: cfg.PeerURI,
			ClientCertificate: cfg.TLSConfig.Certificates[0], RootCAs: cfg.TLSConfig.RootCAs,
			Timeout: timeout, RequestLimit: maxRequestBody, ResponseLimit: maxResponseBody,
		})
		if err != nil {
			return registryOwner{}, err
		}
		return registryOwner{id: cfg.ID, pinned: client}, nil
	}
	clientTLS := cfg.TLSConfig.Clone()
	clientTLS.MinVersion = max(clientTLS.MinVersion, tls.VersionTLS12)
	return registryOwner{
		id:       cfg.ID,
		endpoint: endpoint.String(),
		http: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:        clientTLS,
				ForceAttemptHTTP2:      true,
				IdleConnTimeout:        90 * time.Second,
				MaxResponseHeaderBytes: 16 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) Close() {
	for _, owner := range c.registries {
		if owner.http != nil {
			owner.http.CloseIdleConnections()
		}
	}
}

func normalizePlatforms(platforms []string) ([]string, bool) {
	if len(platforms) == 0 || len(platforms) > 32 {
		return nil, false
	}
	for _, platform := range platforms {
		parts := strings.SplitN(platform, "/", 4)
		if len(parts) < 2 || len(parts) > 3 || !platformPart.MatchString(parts[0]) || !platformPart.MatchString(parts[1]) ||
			(len(parts) == 3 && !platformPart.MatchString(parts[2])) {
			return nil, false
		}
	}
	sorted := slices.Clone(platforms)
	slices.Sort(sorted)
	if len(slices.Compact(sorted)) != len(platforms) {
		return nil, false
	}
	return sorted, true
}
