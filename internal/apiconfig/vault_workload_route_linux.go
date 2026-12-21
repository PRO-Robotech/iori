// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type vaultWorkloadRouteConfiguration struct {
	Version            int                             `json:"version"`
	InstallationID     string                          `json:"installationId"`
	Listen             ControllerListener              `json:"listen"`
	CallerURI          string                          `json:"callerUri"`
	Timeout            Duration                        `json:"timeout"`
	KanameIssuer       string                          `json:"kanameIssuer"`
	Kaname             KanameAdmission                 `json:"kaname"`
	Vault              vaultRouteUpstream              `json:"vault"`
	Proof              vaultWorkloadRouteProof         `json:"proof"`
	Observation        protectedWorkloadObservation    `json:"observation"`
	ObservationKVMount string                          `json:"observationKvMount,omitempty"`
	Database           Database                        `json:"database"`
	WAL                WALConfig                       `json:"wal"`
	ScopedObservation  *vaultWorkloadRemoteScope       `json:"scopedObservation,omitempty"`
	NativeObservation  *nativeVaultWorkloadObservation `json:"nativeObservation,omitempty"`
}

type vaultWorkloadRouteProof struct {
	ClusterID     string       `json:"clusterId,omitempty"`
	ProfileID     string       `json:"profileId"`
	ProfileDigest string       `json:"profileDigest,omitempty"`
	Audience      string       `json:"audience"`
	Key           VaultRoleKey `json:"key"`
}

func loadVaultWorkloadRouteConfiguration(path string) (vaultWorkloadRouteConfiguration, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return vaultWorkloadRouteConfiguration{}, errors.New("could not read trusted Vault workload route configuration")
	}
	defer clear(raw)
	var cfg vaultWorkloadRouteConfiguration
	if err := decodeStrictJSON(raw, &cfg, "Vault workload route configuration"); err != nil {
		return vaultWorkloadRouteConfiguration{}, err
	}
	if err := cfg.installedPublicReferences().resolve(raw); err != nil {
		return vaultWorkloadRouteConfiguration{}, err
	}
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) || !ownerhttp.ValidPeerURI(cfg.CallerURI) ||
		budget <= 0 || budget > vaultkv.MaxOperationTime {
		return vaultWorkloadRouteConfiguration{}, errors.New("Vault workload route requires version 1, an installation, a caller URI and a timeout up to 3s")
	}
	if cfg.Vault.OpenBao != nil && !cfg.Vault.OpenBao.valid() {
		return vaultWorkloadRouteConfiguration{}, errors.New("Vault workload route OpenBao login requires a literal JWT mount and role")
	}
	if cfg.NativeObservation != nil {
		if err := cfg.NativeObservation.validateWorkloadSource(); err != nil {
			return vaultWorkloadRouteConfiguration{}, err
		}
		if cfg.Vault.OpenBao == nil || cfg.ScopedObservation != nil || !reflect.ValueOf(cfg.Observation).IsZero() ||
			cfg.Kaname.PortalClientID != "" || len(cfg.Kaname.ServiceAccountClients) != 0 ||
			!jwsv1.ValidID(cfg.Proof.ClusterID) || !jwsv1.ValidID(cfg.Proof.ProfileID) ||
			!workloaddelivery.ValidMaterialDigest(cfg.Proof.ProfileDigest) {
			return vaultWorkloadRouteConfiguration{}, errors.New("native Vault workload observation requires OpenBao, explicit plan profile pins and request-scoped Kaname clients")
		}
		materials := registryMaterialTLS([]string{path, cfg.Listen.CertificateFile, cfg.Listen.KeyFile, cfg.Listen.ClientCAFile,
			cfg.Vault.CAFile, cfg.Database.DSNFile, cfg.Database.CAFile}, cfg.Kaname.TLS, cfg.WAL.Owner.TLS)
		if revocation := cfg.Kaname.SessionRevocation; revocation != nil {
			materials = registryMaterialTLS(materials, revocation.TLS)
		}
		if err := cfg.NativeObservation.Registry.validateBearerMaterial(append(materials, cfg.NativeObservation.registryMaterialFiles()...)...); err != nil {
			return vaultWorkloadRouteConfiguration{}, err
		}
		return cfg, nil
	}
	if cfg.Proof.ClusterID != "" || cfg.Proof.ProfileDigest != "" {
		return vaultWorkloadRouteConfiguration{}, errors.New("native Vault workload proof pins require native observation")
	}
	if !jwsv1.ValidID(cfg.Observation.ClientID) || !jwsv1.ValidID(cfg.Observation.ServiceAccountID) ||
		cfg.Kaname.PortalClientID != "" || len(cfg.Kaname.ServiceAccountClients) != 1 ||
		cfg.Kaname.ServiceAccountClients[cfg.Observation.ClientID] != cfg.Observation.ServiceAccountID {
		return vaultWorkloadRouteConfiguration{}, errors.New("Vault workload route requires the exact observed service account and its admitted Kaname client")
	}
	return cfg, nil
}

// OpenVaultWorkloadRoute prepares a dedicated read-only workload guard. It
// installs its own live observation authorities and opens the shared durable
// attempt ledger before returning the listener.
func OpenVaultWorkloadRoute(ctx context.Context, path string) (*http.Server, func(), error) {
	return openVaultWorkloadRoute(ctx, path, nil, nil, nil)
}

// OpenVaultWorkloadRouteWithScopedObserver explicitly installs the caller-owned
// observation driver for a Deployment guard. It shares the ordinary proof and
// attempt ledger. The driver must supply the complete live owner observation.
func OpenVaultWorkloadRouteWithScopedObserver(ctx context.Context, path string, observe workloadfederation.ScopedGuardObserve) (*http.Server, func(), error) {
	if observe == nil {
		return nil, nil, errors.New("scoped Deployment guard requires an observation driver")
	}
	return openVaultWorkloadRoute(ctx, path, observe, nil, nil)
}

// OpenVaultWorkloadRouteWithRemoteScopedReadback installs a Deployment Guard
// with complete signed owner readback and a separate private Iori identity.
func OpenVaultWorkloadRouteWithRemoteScopedReadback(ctx context.Context, path string,
	readback ScopedDeploymentAfterProfileReadback,
) (*http.Server, func(), error) {
	if readback == nil {
		return nil, nil, errors.New("remote scoped Deployment Guard requires complete owner readback")
	}
	return openVaultWorkloadRoute(ctx, path, nil, readback, nil)
}

func openVaultWorkloadRoute(ctx context.Context, path string, scoped workloadfederation.ScopedGuardObserve,
	readback ScopedDeploymentAfterProfileReadback, provider *databaseWorkloadOpen,
) (*http.Server, func(), error) {
	cfg, err := loadVaultWorkloadRouteConfiguration(path)
	if err != nil {
		return nil, nil, err
	}
	return openLoadedVaultWorkloadRoute(ctx, cfg, scoped, readback, provider)
}

func openLoadedVaultWorkloadRoute(ctx context.Context, cfg vaultWorkloadRouteConfiguration, scoped workloadfederation.ScopedGuardObserve,
	readback ScopedDeploymentAfterProfileReadback, provider *databaseWorkloadOpen,
) (*http.Server, func(), error) {
	if (provider != nil) != (cfg.NativeObservation != nil && len(cfg.NativeObservation.DatabaseMounts) != 0) {
		return nil, nil, errors.New("database workload delivery requires its installed metadata and credential authorities")
	}
	remote := cfg.ScopedObservation != nil
	stock := remote && cfg.ScopedObservation.Deployment != nil
	if (readback != nil || stock) != remote || (stock && readback != nil) || (remote && scoped != nil) {
		return nil, nil, errors.New("remote scoped workload observation requires both its installed profile and owner readback")
	}
	if cfg.NativeObservation != nil && scoped != nil {
		return nil, nil, errors.New("native Vault workload observation requires its installed resolver")
	}
	if (scoped != nil || remote) && cfg.Observation.Job != nil {
		return nil, nil, errors.New("scoped workload observation requires a Deployment guard")
	}
	server, err := cfg.listener()
	if err != nil {
		return nil, nil, err
	}
	route, verifier, err := cfg.proofTrust()
	if err != nil {
		return nil, nil, err
	}
	observationEndpoint, err := cfg.observationEndpoint(route.Endpoint)
	if err != nil {
		return nil, nil, err
	}
	admission, err := cfg.Kaname.load(cfg.KanameIssuer)
	if err != nil {
		return nil, nil, errors.New("could not load Vault workload route Kaname admission material")
	}
	walTLS, err := (ReferenceOwner{Owner: cfg.WAL.Owner, Timeout: cfg.WAL.Timeout}).load()
	if err != nil {
		return nil, nil, errors.New("could not load Vault workload route WAL TLS material")
	}
	if walTLS.PeerURI == installationProxyServerURI && (cfg.CallerURI != installationProxyInternalURI ||
		!installedProxyEndpoint(walTLS.Origin, walTLS.PeerURI, installationProxyWALOrigin) ||
		!ownerhttp.MatchesPeerURI(walTLS.ClientCertificate.Leaf, installationProxyInternalURI)) {
		return nil, nil, errors.New("workload guard requires the internal proxy WAL profile")
	}
	reservedPeers := []string{cfg.CallerURI, walTLS.PeerURI}
	identities := []vaultRouteIdentity{
		{&server.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&admission.TLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth},
		{&walTLS.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}
	if admission.RevocationTLSConfig != nil {
		identities = append(identities, vaultRouteIdentity{&admission.RevocationTLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth})
	}
	if err := componentRouteIdentities(reservedPeers, identities, walTLS); err != nil {
		return nil, nil, err
	}
	wal, err := walauthority.New(walauthority.Config{
		InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: walTLS.Origin, PeerURI: walTLS.PeerURI,
		ClientCertificate: walTLS.ClientCertificate, RootCAs: walTLS.RootCAs, Timeout: walTLS.Timeout,
	})
	if err != nil {
		return nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	var guardObservation vaultpath.WorkloadProjectionReader
	var remoteObservation vaultpath.ScopedWorkloadProjectionReader
	var nativeReader *nativeWorkloadObservation
	closeObservation := func() {}
	switch {
	case cfg.NativeObservation != nil:
		nativeReader, err = cfg.openNativeGuardObservation(ctx, observationEndpoint, reservedPeers, identities)
		if err == nil {
			closeObservation = nativeReader.close
		}
	case remote:
		remoteObservation, closeObservation, err = cfg.openRemoteGuardObservation(route.Endpoint, observationEndpoint,
			reservedPeers, identities, verifier, readback)
	default:
		guardObservation, closeObservation, err = cfg.openGuardObservation(route.Endpoint, observationEndpoint, reservedPeers, identities, scoped)
	}
	if err != nil {
		return nil, nil, err
	}
	var authority *access.DirectKaname
	closeAuthority := func() {}
	if cfg.NativeObservation == nil {
		authority, err = access.NewDirectKaname(admission)
		if err != nil {
			closeObservation()
			return nil, nil, errors.New("invalid Vault workload route Kaname admission configuration")
		}
		closeAuthority = func() { _ = authority.Close() }
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ledger, err := vaultgrant.OpenAttemptStore(startup, database, wal, cfg.InstallationID, store.ContractVaultWorkloadGuard)
	if err != nil {
		closeAuthority()
		closeObservation()
		return nil, nil, err
	}
	stopTiming := func() {}
	if os.Getenv("IORI_WORKLOAD_GUARD_TIMING") == "1" {
		var timingCtx context.Context
		timingCtx, stopTiming = context.WithCancel(ctx)
		route.WorkloadTiming = guardtiming.NewSink(timingCtx, slog.Default())
	}
	release := sync.OnceFunc(func() {
		stopTiming()
		ledger.Close()
		closeAuthority()
		closeObservation()
	})
	switch {
	case cfg.NativeObservation != nil:
		newAuthority := func(approval workloadgrant.Approval) (vaultpath.Authority, func(), error) {
			return openNativeWorkloadKaname(admission, approval)
		}
		server.Handler, err = vaultpath.NewNativeWorkloadHandler(route, verifier, nativeReader.guardResolver(route.Endpoint), newAuthority, ledger)
		if err == nil && provider != nil {
			server.Handler, err = provider.open(ctx, cfg, nativeReader, route, server.Handler, newAuthority, ledger, wal)
		}
	case remoteObservation != nil:
		server.Handler, err = vaultpath.NewScopedWorkloadHandler(route, authority, verifier, remoteObservation, ledger)
	default:
		server.Handler, err = vaultpath.NewWorkloadHandler(route, authority, verifier, guardObservation, ledger)
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	return server, release, nil
}

func openNativeWorkloadKaname(admission access.KanameConfig, approval workloadgrant.Approval) (vaultpath.Authority, func(), error) {
	admission.ServiceAccountClients = map[string]string{approval.ClientID: approval.ServiceAccountID}
	authority, err := access.NewDirectKaname(admission)
	if err != nil {
		return nil, nil, err
	}
	return authority, func() { _ = authority.Close() }, nil
}

func (cfg vaultWorkloadRouteConfiguration) openGuardObservation(guard, observation vaultkv.Endpoint,
	reservedPeers []string, identities []vaultRouteIdentity, scoped workloadfederation.ScopedGuardObserve,
) (vaultpath.WorkloadProjectionReader, func(), error) {
	budget := cfg.Timeout.Value()
	if scoped != nil {
		if err := cfg.Observation.validate(cfg.InstallationID, cfg.KanameIssuer, observation, budget); err != nil {
			return nil, nil, err
		}
		observer, err := workloadfederation.NewScopedWorkloadRouteObserver(guard, cfg.scopedRouteConfig(observation), scoped)
		if err != nil {
			return nil, nil, err
		}
		return observer, func() {}, nil
	}

	profile := protectedObservationProfile{ID: cfg.Proof.ProfileID, Digest: cfg.Vault.ProfileDigest, VaultAudience: cfg.Kaname.Audience}
	observer, closeObservation, err := cfg.Observation.open(cfg.InstallationID, cfg.KanameIssuer, profile, observation,
		budget, reservedPeers, identities)
	if err != nil {
		return nil, nil, err
	}
	route, err := workloadfederation.NewWorkloadRouteObserver(guard, observer)
	if err != nil {
		closeObservation()
		return nil, nil, err
	}
	return route, closeObservation, nil
}

func (cfg vaultWorkloadRouteConfiguration) observationEndpoint(guard vaultkv.Endpoint) (vaultkv.Endpoint, error) {
	if cfg.ObservationKVMount != "" {
		guard.KVMount = cfg.ObservationKVMount
	}
	if err := guard.Validate(); err != nil {
		return vaultkv.Endpoint{}, errors.New("Vault workload route requires a valid canonical observation mount")
	}
	return guard, nil
}

func (cfg vaultWorkloadRouteConfiguration) listener() (*http.Server, error) {
	common := vaultRouteConfiguration{Listen: cfg.Listen, CallerURI: cfg.CallerURI, Timeout: cfg.Timeout}
	server, err := common.listener()
	if err != nil {
		return nil, err
	}
	if cfg.NativeObservation != nil {
		server.ReadTimeout = vaultpath.NativeWorkloadTimeout + server.ReadHeaderTimeout
		server.WriteTimeout = server.ReadTimeout
	}
	server.MaxHeaderBytes = vaultpath.MaxTokenBytes + workloadgrant.MaxProofBytes + (4 << 10)
	return server, nil
}

func (cfg vaultWorkloadRouteConfiguration) proofTrust() (vaultpath.Config, *workloadgrant.Verifier, error) {
	if !exactHTTPSOrigin(cfg.Vault.Origin) {
		return vaultpath.Config{}, nil, errors.New("Vault workload route requires an exact Vault HTTPS origin")
	}
	roots, err := LoadRoots(cfg.Vault.CAFile)
	if err != nil {
		return vaultpath.Config{}, nil, errors.New("could not load trusted Vault workload route server CA")
	}
	endpoint := vaultkv.Endpoint{Origin: cfg.Vault.Origin, Namespace: cfg.Vault.Namespace, KVMount: cfg.Vault.KVMount,
		AuthMode: vaultkv.AuthProtectedOAuth}
	login, err := cfg.Vault.openBaoLogin(endpoint)
	if err != nil {
		return vaultpath.Config{}, nil, err
	}
	verifier, err := cfg.workloadVerifier(endpoint)
	if err != nil {
		return vaultpath.Config{}, nil, err
	}
	return vaultpath.Config{Endpoint: endpoint, CallerURI: cfg.CallerURI, RootCAs: roots, Timeout: cfg.Timeout.Value(), OpenBao: login}, verifier, nil
}

func (cfg vaultWorkloadRouteConfiguration) workloadVerifier(endpoint vaultkv.Endpoint) (*workloadgrant.Verifier, error) {
	proofKey, err := decodeProofKey(cfg.Proof.Key.PublicKey)
	if err != nil {
		return nil, errors.New("invalid Vault workload operation proof public key")
	}
	clusterID, profileDigest := cfg.Observation.Slot.ClusterID, cfg.Vault.ProfileDigest
	if cfg.NativeObservation != nil {
		clusterID, profileDigest = cfg.Proof.ClusterID, cfg.Proof.ProfileDigest
	}
	return workloadgrant.NewVerifier(workloadgrant.Config{
		InstallationID: cfg.InstallationID, ClusterID: clusterID, ProfileID: cfg.Proof.ProfileID,
		ProfileDigest: profileDigest, Audience: cfg.Proof.Audience, OAuthIssuer: cfg.KanameIssuer,
		VaultAudience: cfg.Kaname.Audience, Endpoint: endpoint, JobTargetID: cfg.Observation.jobTargetID(),
		AllowNativeJobs: cfg.NativeObservation != nil && cfg.NativeObservation.Job != nil,
	}, vaultgrant.RoleKey{Issuer: cfg.Proof.Key.Issuer, KeyID: cfg.Proof.Key.KeyID, Key: proofKey})
}
