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
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/walauthority"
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
	Observation       protectedWorkloadObservation    `json:"observation"`
	Routes            []workloadDeliveryGuardRoute    `json:"routes"`
	JobIssuance       *jobIssuanceConfiguration       `json:"jobIssuance,omitempty"`
	ClusterID         string                          `json:"clusterId,omitempty"`
	NativeObservation *nativeVaultWorkloadObservation `json:"nativeObservation,omitempty"`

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
	if cfg.NativeObservation != nil {
		release, err := cfg.installNative(ctx, server)
		if err != nil {
			return nil, nil, err
		}
		return server, release, nil
	}
	release, err := cfg.install(ctx, server)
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
	if cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.clusterID()) ||
		!jwsv1.ValidID(cfg.ProfileID) || !workloaddelivery.ValidMaterialDigest(cfg.ProfileDigest) ||
		cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > vaultkv.MaxOperationTime {
		return errors.New("workload delivery owner requires version 1, exact installation and profile pins, and an upstream timeout up to 3s")
	}
	if cfg.NativeObservation != nil {
		return cfg.validateNative()
	}
	if cfg.NativeJobMigration != nil {
		return errors.New("migration delivery requires an installed native Job and database profile")
	}
	if cfg.ClusterID != "" {
		return errors.New("native cluster and Vault profile pins require native workload observation")
	}
	if !exactHTTPSOrigin(cfg.KanameIssuer) || !validMaterialPath(cfg.KanameTokenCAFile) ||
		!workloaddelivery.ValidSubjectTokenAudience(cfg.Kaname.Audience) || cfg.Kaname.Audience == cfg.KanameIssuer ||
		cfg.Kaname.Timeout.Value() <= 0 || cfg.Kaname.Timeout.Value() > vaultkv.MaxOperationTime || cfg.Kaname.PortalClientID != "" ||
		!jwsv1.ValidID(cfg.Observation.ClientID) || !jwsv1.ValidID(cfg.Observation.ServiceAccountID) ||
		len(cfg.Kaname.ServiceAccountClients) != 1 || cfg.Kaname.ServiceAccountClients[cfg.Observation.ClientID] != cfg.Observation.ServiceAccountID {
		return errors.New("workload delivery requires a dedicated Kaname OAuth audience, issuer and exact service account client")
	}
	if cfg.TokenReview.LocalController || cfg.TokenReview.Origin != "" || cfg.TokenReview.CAFile != "" ||
		!validMaterialPath(cfg.TokenReview.CredentialFile) || !validMaterialPath(cfg.Observation.Kubernetes.TokenFile) ||
		cfg.TokenReview.CredentialFile == cfg.Observation.Kubernetes.TokenFile ||
		cfg.TokenReview.CredentialFile == cfg.Observation.Kubernetes.RetirementReadTokenFile ||
		cfg.TokenReview.CredentialFile == cfg.Observation.Material.Kubernetes.ReadTokenFile ||
		cfg.TokenReview.CredentialFile == cfg.Observation.Controller.BearerFile {
		return errors.New("workload delivery requires separate Kubernetes TokenReview and observation credentials")
	}
	if (cfg.Observation.Job == nil) != (cfg.JobIssuance == nil) {
		return errors.New("an installed protected Job requires a dedicated issuance journal")
	}
	if issuance := cfg.JobIssuance; issuance != nil {
		if cfg.Observation.jobTargetID() == "" || !validMaterialPath(issuance.Database.DSNFile) ||
			!validMaterialPath(issuance.Database.CAFile) || issuance.Database.DSNFile == issuance.Database.CAFile ||
			!exactHTTPSOrigin(issuance.WAL.Owner.Origin) || !ownerhttp.ValidPeerURI(issuance.WAL.Owner.PeerURI) ||
			issuance.WAL.Timeout.Value() <= 0 || issuance.WAL.Timeout.Value() > vaultkv.MaxOperationTime {
			return errors.New("Job issuance requires an installed protected Job, dedicated database and pinned WAL authority")
		}
	}
	return cfg.validateRoutes()
}

// Database routes inherit the primary Guard origin, TLS identity, signing
// key and audience. A database mount cannot introduce another receiver.
func (cfg workloadDeliveryOwnerConfiguration) databaseRoutes() []string {
	if cfg.NativeObservation != nil {
		return cfg.NativeObservation.DatabaseMounts
	}
	return nil
}

func (cfg workloadDeliveryOwnerConfiguration) validateRoutes() error {
	primary := cfg.ObservationVault.endpoint(cfg.ObservationVault.KVMount)
	if !exactHTTPSOrigin(primary.Origin) || primary.Validate() != nil {
		return errors.New("workload delivery requires an exact protected Vault observation endpoint")
	}
	database := cfg.databaseRoutes()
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
	budget := workloaddelivery.MaxPrepareDuration
	if cfg.NativeObservation != nil {
		budget = workloaddelivery.MaxDeploymentPrepareDuration
	}
	server := &http.Server{
		Addr: cfg.Listen.Address, Protocols: protocols,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
			ClientAuth: tls.NoClientCert, SessionTicketsDisabled: true},
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: workloaddelivery.MaxPrepareDuration,
		WriteTimeout: budget + 2*time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	return server, nil
}

func (cfg workloadDeliveryOwnerConfiguration) install(ctx context.Context, server *http.Server) (_ func(), err error) {
	budget := cfg.Timeout.Value()
	admission, err := cfg.Kaname.load(cfg.KanameIssuer)
	if err != nil {
		return nil, errors.New("could not load dedicated workload delivery Kaname admission material")
	}
	identities := []vaultRouteIdentity{
		{&server.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&admission.TLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth},
	}
	if admission.RevocationTLSConfig != nil {
		identities = append(identities, vaultRouteIdentity{&admission.RevocationTLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth})
	}
	routes, peers, routesTLS, err := cfg.openRoutes(budget)
	if err != nil {
		return nil, err
	}
	identities = append(identities, routesTLS...)
	var walTLS ownerhttp.Config
	if cfg.JobIssuance != nil {
		wal := cfg.JobIssuance.WAL
		peers = append(peers, wal.Owner.PeerURI)
		walTLS, err = loadWorkloadOwnerTransport(wal.Owner, wal.Timeout.Value(), peers...)
		if err != nil {
			return nil, err
		}
		identities = append(identities, vaultRouteIdentity{&walTLS.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return nil, err
	}
	reviewer, err := cfg.openTokenReview(ctx, budget)
	if err != nil {
		return nil, err
	}
	kanameRoots, err := LoadRoots(cfg.KanameTokenCAFile)
	if err != nil {
		return nil, errors.New("could not load pinned Kaname OAuth token endpoint trust")
	}
	authority, err := access.NewDirectKaname(admission)
	if err != nil {
		return nil, errors.New("invalid workload delivery Kaname admission configuration")
	}
	var releaseObservation func()
	var receiptStore *jobissuance.Postgres
	release := sync.OnceFunc(func() {
		if receiptStore != nil {
			receiptStore.Close()
		}
		if releaseObservation != nil {
			releaseObservation()
		}
		_ = authority.Close()
	})
	defer func() {
		if err != nil {
			release()
		}
	}()
	tokens, err := workloadfederation.NewTokenClient(workloadfederation.TokenConfig{
		Origin: cfg.KanameIssuer, Audience: cfg.Kaname.Audience, RootCAs: kanameRoots, Timeout: budget,
	}, authority)
	if err != nil {
		return nil, err
	}
	endpoint := cfg.ObservationVault.endpoint(cfg.ObservationVault.KVMount)
	profile := protectedObservationProfile{ID: cfg.ProfileID, Digest: cfg.ProfileDigest, VaultAudience: cfg.Kaname.Audience}
	observer, releaseObservation, err := cfg.Observation.open(cfg.InstallationID, cfg.KanameIssuer, profile, endpoint, budget, peers, identities)
	if err != nil {
		return nil, err
	}
	broker, err := workloadfederation.NewBroker(cfg.InstallationID, cfg.Observation.Slot.ClusterID, reviewer, tokens, observer.ObserveDelivery)
	if err != nil {
		return nil, err
	}
	var recorder jobissuance.Recorder
	if cfg.JobIssuance != nil {
		receiptStore, err = cfg.openJobIssuance(ctx, walTLS)
		if err != nil {
			return nil, err
		}
		recorder = receiptStore
	}
	owner, err := workloadfederation.NewDeliveryOwner(broker, observer, routes, recorder)
	if err != nil {
		return nil, err
	}
	server.Handler, err = workloadfederation.NewPrepareHandler(owner)
	if err != nil {
		return nil, err
	}
	return release, nil
}

func (cfg workloadDeliveryOwnerConfiguration) openJobIssuance(ctx context.Context, wal ownerhttp.Config) (*jobissuance.Postgres, error) {
	database, err := cfg.JobIssuance.Database.Load()
	if err != nil {
		return nil, err
	}
	authority, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.JobIssuance.WAL.Profile, Origin: wal.Origin,
		PeerURI: wal.PeerURI, ClientCertificate: wal.ClientCertificate, RootCAs: wal.RootCAs, Timeout: wal.Timeout})
	if err != nil {
		return nil, err
	}
	slot := cfg.Observation.Slot
	startup, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
	defer cancel()
	return jobissuance.OpenPostgres(startup, database, authority, jobissuance.Slot{InstallationID: cfg.InstallationID,
		AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID,
		EnvironmentID: slot.EnvironmentID, ComponentID: slot.ComponentID})
}

func (cfg workloadDeliveryOwnerConfiguration) openTokenReview(ctx context.Context, budget time.Duration) (*workloadfederation.TokenReviewer, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("workload delivery TokenReview startup interrupted")
	}
	kubernetes := cfg.Observation.Kubernetes
	roots, err := LoadRoots(kubernetes.CAFile)
	if err != nil {
		return nil, errors.New("could not load the pinned Kubernetes TokenReview CA")
	}
	credential := distinctWorkloadReviewCredential(cfg.TokenReview.CredentialFile, kubernetes.TokenFile,
		cfg.Observation.Material.Kubernetes.ReadTokenFile)
	if _, err := credential(ctx); err != nil {
		return nil, err
	}
	return workloadfederation.NewTokenReviewer(workloadfederation.TokenReviewConfig{
		Origin: kubernetes.Origin, Issuer: cfg.TokenReview.Issuer, RootCAs: roots, Credential: credential, Timeout: budget,
	})
}

func distinctWorkloadReviewCredential(reviewFile string, readFiles ...string) func(context.Context) (string, error) {
	review := effectTokenFile(reviewFile, true)
	readers := make([]func(context.Context) (string, error), 0, len(readFiles))
	for _, file := range readFiles {
		readers = append(readers, effectTokenFile(file, true))
	}
	return func(ctx context.Context) (string, error) {
		reviewToken, err := review(ctx)
		if err != nil || reviewToken == "" {
			return "", errors.New("could not load the dedicated Kubernetes TokenReview credential")
		}
		for _, read := range readers {
			readToken, err := read(ctx)
			if err != nil || readToken == "" || readToken == reviewToken {
				return "", errors.New("workload delivery requires distinct Kubernetes TokenReview and observation credentials")
			}
		}
		return reviewToken, nil
	}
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
			mounts = append(mounts, cfg.databaseRoutes()...)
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
				InstallationID: cfg.InstallationID, ClusterID: cfg.clusterID(),
				ProfileID: cfg.ProfileID, ProfileDigest: cfg.ProfileDigest, Audience: route.ProofAudience,
				OAuthIssuer: cfg.KanameIssuer, VaultAudience: cfg.Kaname.Audience, Endpoint: endpoint, JobTargetID: cfg.Observation.jobTargetID(),
				AllowNativeJobs: cfg.NativeObservation != nil && cfg.NativeObservation.Job != nil && mount == cfg.ObservationVault.KVMount,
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
