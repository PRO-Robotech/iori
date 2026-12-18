// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const vaultRouteName = "protected Vault route"

// Leave time for the remaining proxy listeners within the startup probe budget.
const vaultRouteOAuthProjectionWait = 40 * time.Second

type vaultRouteConfiguration struct {
	Version        int                  `json:"version"`
	InstallationID string               `json:"installationId"`
	Listen         ControllerListener   `json:"listen"`
	CallerURI      string               `json:"callerUri"`
	Timeout        Duration             `json:"timeout"`
	KanameIssuer   string               `json:"kanameIssuer"`
	Kaname         KanameAdmission      `json:"kaname"`
	Vault          vaultRouteUpstream   `json:"vault"`
	Proof          vaultRouteProof      `json:"proof"`
	Projection     vaultRouteProjection `json:"projection"`
	Database       Database             `json:"database"`
	WAL            WALConfig            `json:"wal"`
}

type vaultRouteUpstream struct {
	Origin        string             `json:"origin"`
	Namespace     string             `json:"namespace"`
	KVMount       string             `json:"kvMount"`
	CAFile        string             `json:"caFile"`
	ProfileDigest string             `json:"profileDigest"`
	OpenBao       *vaultRouteOpenBao `json:"openBao,omitempty"`
}

type vaultRouteOpenBao struct {
	AuthMount      string `json:"authMount"`
	Role           string `json:"role"`
	RevisionDigest string `json:"revisionDigest"`
}

func (v vaultRouteOpenBao) valid() bool {
	return vaultkv.ValidOpenBaoJWTLogin(v.AuthMount, v.Role)
}

func (v vaultRouteUpstream) openBaoLogin(endpoint vaultkv.Endpoint) (*vaultpath.OpenBaoInline, error) {
	if v.OpenBao == nil {
		return nil, nil
	}
	login := v.OpenBao
	digest := vaultkv.OpenBaoProfileDigest(endpoint, login.AuthMount, login.Role, login.RevisionDigest)
	if digest == "" || digest != v.ProfileDigest {
		return nil, errors.New("Vault route OpenBao login does not match the installed profile digest")
	}
	return &vaultpath.OpenBaoInline{AuthMount: login.AuthMount, Role: login.Role}, nil
}

type vaultRouteProof struct {
	Audience              string                 `json:"audience"`
	Key                   VaultRoleKey           `json:"key"`
	ClientBindings        map[string]string      `json:"clientBindings"`
	CLIClientBindingFiles *CLIClientBindingFiles `json:"cliClientBindingFiles,omitempty"`
	BodyKeyID             string                 `json:"bodyKeyId"`
	BodyKeyFile           string                 `json:"bodyKeyFile"`
}

type vaultRouteProjection struct {
	Owner    ReadOwner    `json:"owner"`
	Audience string       `json:"audience"`
	Key      VaultRoleKey `json:"key"`
}

func loadVaultRouteConfiguration(ctx context.Context, path string) (vaultRouteConfiguration, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return vaultRouteConfiguration{}, errors.New("could not read trusted Vault route configuration")
	}
	defer clear(raw)
	var cfg vaultRouteConfiguration
	if err := decodeStrictJSON(raw, &cfg, "Vault route configuration"); err != nil {
		return vaultRouteConfiguration{}, err
	}
	if err := cfg.installedPublicReferences().resolve(raw); err != nil {
		return vaultRouteConfiguration{}, err
	}
	if cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) ||
		!ownerhttp.ValidPeerURI(cfg.CallerURI) || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > vaultkv.MaxOperationTime {
		return vaultRouteConfiguration{}, errors.New("Vault route requires version 1, an installation, a caller URI and a timeout up to 3s")
	}
	if cfg.Vault.OpenBao != nil && !cfg.Vault.OpenBao.valid() {
		return vaultRouteConfiguration{}, errors.New("Vault route OpenBao login requires a literal JWT mount and role")
	}
	if files := cfg.Proof.CLIClientBindingFiles; files != nil {
		wait, cancel := context.WithTimeout(ctx, vaultRouteOAuthProjectionWait)
		defer cancel()
		mount := filepath.Dir(path)
		cfg.Proof.ClientBindings, err = files.bindWithReader(&cfg.Kaname, cfg.Proof.ClientBindings, func(path string) (string, error) {
			return awaitProjectedCLIClientID(wait, mount, path)
		})
		if err != nil {
			return vaultRouteConfiguration{}, err
		}
	}
	return cfg, nil
}

// OpenVaultRoute prepares the direct OAuth ingress and confirms access to its
// shared PostgreSQL attempt ledger before returning the listener.
func OpenVaultRoute(ctx context.Context, path string) (*http.Server, func(), error) {
	cfg, err := loadVaultRouteConfiguration(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	server, err := cfg.listener()
	if err != nil {
		return nil, nil, err
	}
	route, verifier, projectionKey, err := cfg.proofTrust()
	if err != nil {
		return nil, nil, err
	}
	admission, err := cfg.Kaname.load(cfg.KanameIssuer)
	if err != nil {
		return nil, nil, errors.New("could not load Vault route Kaname admission material")
	}
	projection, wal, err := cfg.owners(server.TLSConfig, admission, projectionKey)
	if err != nil {
		return nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	authority, err := access.NewDirectKaname(admission)
	if err != nil {
		return nil, nil, errors.New("invalid Vault route Kaname admission configuration")
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ledger, err := vaultgrant.OpenAttemptStore(startup, database, wal, cfg.InstallationID)
	if err != nil {
		_ = authority.Close()
		return nil, nil, err
	}
	release := func() {
		ledger.Close()
		_ = authority.Close()
	}
	server.Handler, err = vaultpath.NewHandler(route, authority, verifier, projection, ledger)
	if err != nil {
		release()
		return nil, nil, err
	}
	return server, release, nil
}

func (cfg vaultRouteConfiguration) listener() (*http.Server, error) {
	server, err := ownerListener(cfg.Listen, vaultRouteName, cfg.Timeout.Value())
	if err != nil {
		return nil, err
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	server.Protocols = protocols
	server.SetKeepAlivesEnabled(false)
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.SessionTicketsDisabled = true
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], cfg.CallerURI) {
			return errors.New("Vault route client certificate does not match the installed caller URI")
		}
		return nil
	}
	server.ReadHeaderTimeout = min(cfg.Timeout.Value(), 2*time.Second)
	server.ReadTimeout = cfg.Timeout.Value()
	server.WriteTimeout = 2 * cfg.Timeout.Value()
	server.MaxHeaderBytes = vaultpath.MaxTokenBytes + vaultpath.MaxProofBytes + (4 << 10)
	return server, nil
}

func (cfg vaultRouteConfiguration) proofTrust() (vaultpath.Config, *vaultgrant.ProtectedProofVerifier, vaultgrant.RoleKey, error) {
	if !exactHTTPSOrigin(cfg.Vault.Origin) {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("Vault route requires an exact Vault HTTPS origin")
	}
	roots, err := LoadRoots(cfg.Vault.CAFile)
	if err != nil {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("could not load trusted Vault route server CA")
	}
	proofKey, err := decodeProofKey(cfg.Proof.Key.PublicKey)
	if err != nil {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("invalid Vault route operation proof public key")
	}
	projectionKey, err := decodeProofKey(cfg.Projection.Key.PublicKey)
	if err != nil {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("invalid Vault route projection public key")
	}
	bodyKey, err := readMaterial(cfg.Proof.BodyKeyFile, sha256.Size, true)
	defer clear(bodyKey)
	if err != nil || len(bodyKey) != sha256.Size {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("Vault route body authentication requires a trusted 32-byte key file")
	}
	if bytes.Equal(proofKey, projectionKey) || bytes.Equal(bodyKey, projectionKey) ||
		cfg.Proof.Key.Issuer == cfg.Projection.Key.Issuer || cfg.Projection.Key.Issuer == cfg.KanameIssuer ||
		cfg.Projection.Audience == cfg.Proof.Audience || cfg.Projection.Audience == cfg.Kaname.Audience {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("Vault route requires separate operation and projection attestations")
	}
	for _, client := range cfg.Proof.ClientBindings {
		if client != cfg.Kaname.PortalClientID && cfg.Kaname.ServiceAccountClients[client] == "" {
			return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, errors.New("Vault route client binding must target an admitted OAuth client")
		}
	}
	endpoint := vaultkv.Endpoint{Origin: cfg.Vault.Origin, Namespace: cfg.Vault.Namespace, KVMount: cfg.Vault.KVMount,
		AuthMode: vaultkv.AuthProtectedOAuth}
	login, err := cfg.Vault.openBaoLogin(endpoint)
	if err != nil {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, err
	}
	profile := vaultgrant.Profile{InstallationID: cfg.InstallationID, KVMount: endpoint.KVMount,
		VaultProfileDigest: cfg.Vault.ProfileDigest, VaultAudience: cfg.Kaname.Audience, AuthMode: endpoint.AuthMode}
	verifier, err := vaultgrant.NewProtectedProofVerifier(vaultgrant.ProtectedProofConfig{
		Profile: profile, Endpoint: endpoint, Audience: cfg.Proof.Audience, OAuthIssuer: cfg.KanameIssuer,
		ClientBindings: cfg.Proof.ClientBindings, BodyKeyID: cfg.Proof.BodyKeyID, BodyKey: bodyKey,
	}, vaultgrant.RoleKey{Issuer: cfg.Proof.Key.Issuer, KeyID: cfg.Proof.Key.KeyID, Key: proofKey})
	if err != nil {
		return vaultpath.Config{}, nil, vaultgrant.RoleKey{}, err
	}
	return vaultpath.Config{Endpoint: endpoint, CallerURI: cfg.CallerURI, RootCAs: roots, Timeout: cfg.Timeout.Value(), OpenBao: login},
		verifier, vaultgrant.RoleKey{Issuer: cfg.Projection.Key.Issuer, KeyID: cfg.Projection.Key.KeyID, Key: projectionKey}, nil
}

func (cfg vaultRouteConfiguration) owners(server *tls.Config, admission access.KanameConfig, key vaultgrant.RoleKey,
) (*vaultgrant.ProtectedProjectionOwner, *walauthority.Client, error) {
	projectionTLS, err := (ReferenceOwner{Owner: cfg.Projection.Owner, Timeout: cfg.Timeout}).load()
	if err != nil {
		return nil, nil, errors.New("could not load Vault route projection TLS material")
	}
	walTLS, err := (ReferenceOwner{Owner: cfg.WAL.Owner, Timeout: cfg.WAL.Timeout}).load()
	if err != nil {
		return nil, nil, errors.New("could not load Vault route WAL TLS material")
	}
	if projectionTLS.PeerURI == walTLS.PeerURI &&
		(cfg.CallerURI != installationAPIProxyURI || !installedProxyEndpoint(projectionTLS.Origin, projectionTLS.PeerURI, installationProxyPolicyOrigin) ||
			!installedProxyEndpoint(walTLS.Origin, walTLS.PeerURI, installationProxyWALOrigin) ||
			!ownerhttp.MatchesPeerURI(projectionTLS.ClientCertificate.Leaf, installationProxyInternalURI) ||
			!sameComponentTransport(projectionTLS, walTLS)) {
		return nil, nil, errors.New("shared WAL and projection require the installed internal proxy profile")
	}
	reserved := []string{cfg.CallerURI, projectionTLS.PeerURI, walTLS.PeerURI}
	identities := []vaultRouteIdentity{
		{&server.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&admission.TLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth},
		{&projectionTLS.ClientCertificate, x509.ExtKeyUsageClientAuth},
		{&walTLS.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}
	if admission.RevocationTLSConfig != nil {
		identities = append(identities, vaultRouteIdentity{&admission.RevocationTLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth})
	}
	if err := componentRouteIdentities(reserved, identities, projectionTLS, walTLS); err != nil {
		return nil, nil, err
	}
	projectionTLS.MinTLSVersion = tls.VersionTLS13
	projection, err := vaultgrant.NewProtectedProjectionOwner(cfg.InstallationID,
		projectionTLS.ClientCertificate.Leaf.URIs[0].String(), cfg.Vault.ProfileDigest, cfg.Projection.Audience, key, projectionTLS)
	if err != nil {
		return nil, nil, err
	}
	wal, err := walauthority.New(walauthority.Config{
		InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: walTLS.Origin, PeerURI: walTLS.PeerURI,
		ClientCertificate: walTLS.ClientCertificate, RootCAs: walTLS.RootCAs, Timeout: walTLS.Timeout,
	})
	return projection, wal, err
}

type vaultRouteIdentity struct {
	certificate *tls.Certificate
	usage       x509.ExtKeyUsage
}

func separateVaultRouteIdentities(peers []string, identities []vaultRouteIdentity) error {
	seenURIs := make(map[string]bool, len(peers)+len(identities))
	seenKeys := make(map[string]bool, len(identities))
	for _, peer := range peers {
		if !ownerhttp.ValidPeerURI(peer) || seenURIs[peer] {
			return errors.New("Vault route requires distinct pinned peer identities")
		}
		seenURIs[peer] = true
	}
	now := time.Now()
	for _, identity := range identities {
		pair := identity.certificate
		if pair == nil || len(pair.Certificate) == 0 {
			return errors.New("Vault route TLS identity requires a certificate")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
			!slices.Contains(leaf.ExtKeyUsage, identity.usage) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return errors.New("Vault route requires a valid role-specific TLS certificate with one SPIFFE URI")
		}
		uri := leaf.URIs[0].String()
		key := string(leaf.RawSubjectPublicKeyInfo)
		if !ownerhttp.ValidPeerURI(uri) || !ownerhttp.MatchesPeerURI(leaf, uri) || seenURIs[uri] || seenKeys[key] {
			return errors.New("Vault route requires separate TLS identities and keys")
		}
		pair.Leaf = leaf
		seenURIs[uri] = true
		seenKeys[key] = true
	}
	return nil
}
