//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type workloadDeliveryOwnerConfiguration struct {
	Version           int                             `json:"version"`
	InstallationID    string                          `json:"installationId"`
	Timeout           Duration                        `json:"timeout"`
	Listen            HTTPSListener                   `json:"listen"`
	KanameIssuer      string                          `json:"kanameIssuer"`
	Kaname            KanameAdmission                 `json:"kaname"`
	KanameTokenCAFile string                          `json:"kanameTokenCaFile"`
	TokenReview       workloadDeliveryTokenReview     `json:"tokenReview"`
	ProfileID         string                          `json:"profileId"`
	ProfileDigest     string                          `json:"profileDigest"`
	ObservationVault  workloadDeliveryVault           `json:"observationVault"`
	Routes            []workloadDeliveryGuardRoute    `json:"routes"`
	JobIssuance       *jobIssuanceConfiguration       `json:"jobIssuance,omitempty"`
	ClusterID         string                          `json:"clusterId"`
	NativeObservation *nativeVaultWorkloadObservation `json:"nativeObservation"`

	NativeJobMigration *NativeCNPGJobMigrationConfig `json:"nativeJobMigration,omitempty"`
}

type jobIssuanceConfiguration struct {
	Database Database  `json:"database"`
	WAL      WALConfig `json:"wal"`
}

type workloadDeliveryTokenReview struct {
	Origin          string `json:"origin,omitempty"`
	CAFile          string `json:"caFile,omitempty"`
	Issuer          string `json:"issuer"`
	CredentialFile  string `json:"credentialFile,omitempty"`
	LocalController bool   `json:"localController,omitempty"`
}

func (r *workloadDeliveryTokenReview) UnmarshalJSON(raw []byte) error {
	type review workloadDeliveryTokenReview
	var decoded review
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	if decoded.LocalController {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 2 || fields["issuer"] == nil || fields["localController"] == nil {
			return errors.New("local TokenReview requires only the issuer and local controller mode")
		}
	}
	*r = workloadDeliveryTokenReview(decoded)
	return nil
}

type workloadDeliveryVault struct {
	Origin    string `json:"origin"`
	Namespace string `json:"namespace"`
	KVMount   string `json:"kvMount"`
}

type workloadDeliveryGuardRoute struct {
	KVMount       string       `json:"kvMount"`
	Guard         ReadOwner    `json:"guard"`
	ProofAudience string       `json:"proofAudience"`
	Signer        effectSigner `json:"signer"`
}

// OpenWorkloadDeliveryOwner assembles the external Pod HTTPS listener and
// returns its upstream cleanup. Requests use native Kubernetes TokenReview,
// Kaname OAuth and the installed guarded Vault routes.
func OpenWorkloadDeliveryOwner(ctx context.Context, path string) (*http.Server, func(), error) {
	cfg, err := loadWorkloadDeliveryOwnerConfiguration(path)
	if err != nil {
		return nil, nil, err
	}
	server, err := cfg.listener()
	if err != nil {
		return nil, nil, err
	}
	release, err := cfg.installNative(ctx, server)
	if err != nil {
		return nil, nil, err
	}
	return server, release, nil
}

func loadWorkloadDeliveryOwnerConfiguration(path string) (workloadDeliveryOwnerConfiguration, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return workloadDeliveryOwnerConfiguration{}, errors.New("could not read trusted workload delivery owner configuration")
	}
	defer clear(raw)
	var cfg workloadDeliveryOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "workload delivery owner configuration"); err != nil {
		return workloadDeliveryOwnerConfiguration{}, err
	}
	if err := cfg.installedPublicReferences().resolve(raw); err != nil {
		return workloadDeliveryOwnerConfiguration{}, err
	}
	if err := cfg.validate(); err != nil {
		return workloadDeliveryOwnerConfiguration{}, err
	}
	return cfg, nil
}

func (cfg workloadDeliveryOwnerConfiguration) validate() error {
	if cfg.NativeObservation == nil {
		return errors.New("workload delivery requires installed native observation")
	}
	if cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.ClusterID) ||
		!jwsv1.ValidID(cfg.ProfileID) || !workloaddelivery.ValidMaterialDigest(cfg.ProfileDigest) ||
		cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > vaultkv.MaxOperationTime {
		return errors.New("workload delivery owner requires version 1, exact installation and profile pins, and an upstream timeout up to 3s")
	}
	return cfg.validateNative()
}

func (cfg workloadDeliveryOwnerConfiguration) validateRoutes() error {
	primary := cfg.ObservationVault.endpoint(cfg.ObservationVault.KVMount)
	if !exactHTTPSOrigin(primary.Origin) || primary.Validate() != nil {
		return errors.New("workload delivery requires an exact protected Vault observation endpoint")
	}
	database := cfg.NativeObservation.DatabaseMounts
	if len(database) > 0 && (len(database) != 1 || primary.Namespace != "" || len(cfg.Routes) != 1 ||
		!workloaddelivery.ValidDatabaseMounts(primary, database)) {
		return errors.New("database delivery requires one installed mount on the primary Guard")
	}
	mounts := make(map[string]bool, len(cfg.Routes))
	guardOrigins := make(map[string]bool, len(cfg.Routes))
	for _, route := range cfg.Routes {
		if cfg.ObservationVault.endpoint(route.KVMount).Validate() != nil || mounts[route.KVMount] ||
			!exactHTTPSOrigin(route.Guard.Origin) || route.Guard.Origin == primary.Origin || guardOrigins[route.Guard.Origin] ||
			!ownerhttp.ValidPeerURI(route.Guard.PeerURI) || !validMaterialPath(route.Signer.SeedFile) {
			return errors.New("workload delivery routes require unique Vault mounts and pinned independent guard receivers")
		}
		mounts[route.KVMount] = true
		guardOrigins[route.Guard.Origin] = true
	}
	if !mounts[primary.KVMount] {
		return errors.New("workload delivery requires a route for the Vault observation mount")
	}
	return nil
}

func (vault workloadDeliveryVault) endpoint(mount string) vaultkv.Endpoint {
	return vaultkv.Endpoint{Origin: vault.Origin, Namespace: vault.Namespace, KVMount: mount, AuthMode: vaultkv.AuthProtectedOAuth}
}

func (cfg workloadDeliveryOwnerConfiguration) listener() (*http.Server, error) {
	host, port, splitErr := net.SplitHostPort(cfg.Listen.Address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if splitErr != nil || portErr != nil || number == 0 || strings.ContainsAny(host, " \t\r\n/?#@") {
		return nil, errors.New("workload delivery owner requires an explicit TCP address and port")
	}
	certificate, err := loadKeyPair(cfg.Listen.CertificateFile, cfg.Listen.KeyFile)
	if err != nil {
		return nil, errors.New("could not load the workload delivery listener certificate and key")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	server := &http.Server{
		Addr: cfg.Listen.Address, Protocols: protocols,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
			ClientAuth: tls.NoClientCert, SessionTicketsDisabled: true},
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: workloaddelivery.MaxPrepareDuration,
		WriteTimeout: workloaddelivery.MaxDeploymentPrepareDuration + 2*time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	return server, nil
}

func (cfg workloadDeliveryOwnerConfiguration) openRoutes(budget time.Duration) ([]workloadfederation.ProtectedReadRoute, []string, []vaultRouteIdentity, error) {
	routes := make([]workloadfederation.ProtectedReadRoute, 0, len(cfg.Routes))
	peers := make([]string, 0, len(cfg.Routes))
	identities := make([]vaultRouteIdentity, 0, len(cfg.Routes))
	for _, route := range cfg.Routes {
		transport, err := loadWorkloadOwnerTransport(route.Guard, budget)
		if err != nil {
			return nil, nil, nil, err
		}
		if transport.PeerURI == installationProxyServerURI &&
			(!installedProxyEndpoint(transport.Origin, transport.PeerURI, installationProxyGuardOrigin) ||
				!ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, installationProxyInternalURI)) {
			return nil, nil, nil, errors.New("installed delivery requires the internal proxy guard")
		}
		mounts := []string{route.KVMount}
		if route.KVMount == cfg.ObservationVault.KVMount {
			// Database routes inherit the primary Guard's dispatch identity and signing key.
			mounts = append(mounts, cfg.NativeObservation.DatabaseMounts...)
		}
		for i, mount := range mounts {
			endpoint := cfg.ObservationVault.endpoint(mount)
			client, err := vaultpath.NewClient(vaultpath.ClientConfig{
				Endpoint: endpoint, Origin: transport.Origin, PeerURI: transport.PeerURI,
				ClientCertificate: transport.ClientCertificate, RootCAs: transport.RootCAs, Timeout: transport.Timeout,
			})
			if err != nil {
				return nil, nil, nil, err
			}
			signer, err := loadWorkloadDeliverySigner(route.Signer, workloadgrant.Config{
				InstallationID: cfg.InstallationID, ClusterID: cfg.ClusterID,
				ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest, Audience: route.ProofAudience,
				OAuthIssuer: cfg.KanameIssuer, VaultAudience: cfg.Kaname.Audience, Endpoint: endpoint,
				AllowNativeJobs: cfg.NativeObservation.Job != nil && mount == cfg.ObservationVault.KVMount,
			})
			if err != nil {
				return nil, nil, nil, err
			}
			routes = append(routes, workloadfederation.ProtectedReadRoute{Signer: signer, Client: client, Database: i != 0})
		}
		peers = append(peers, transport.PeerURI)
		identities = append(identities, vaultRouteIdentity{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	return routes, peers, identities, nil
}

func loadWorkloadDeliverySigner(signing effectSigner, profile workloadgrant.Config) (*workloadgrant.Signer, error) {
	private, err := loadEd25519SigningKey(signing.SeedFile, true)
	if err != nil {
		return nil, errors.New("workload delivery operation proof requires a protected Ed25519 PKCS#8 PEM key or 32-byte raw seed")
	}
	defer clear(private)
	return workloadgrant.NewSigner(profile, vaultgrant.SigningKey{Issuer: signing.Issuer, KeyID: signing.KeyID, Key: private})
}
