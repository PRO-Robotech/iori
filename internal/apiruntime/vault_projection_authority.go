// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

const (
	DeliveryScopedGuardCaller   = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-scoped-workload-guard"
	DeliveryPlanCaller          = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-workload-plan-owner"
	DeliveryProjectionCaller    = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-vault-projection-owner"
	DeliveryScopedProfileCaller = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-workload-profile-owner"
	DeliveryProfileCaller       = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-workload-readback"
	DeliveryObservationPath     = "/internal/iori/v1/delivery-observations"
	WorkloadObservationPath     = "/internal/iori/v1/workload-observations"
	DatabaseLoginPath           = "/internal/iori/v1/database-data-login"
	VaultProofPath              = "/internal/iori/v1/vault-projection-proof"
	WorkloadObservationCaller   = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api"
	ScopedVaultProofCaller      = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-scoped-vault-proof"
	DeploymentVaultProofCaller  = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-deployment-vault-proof"
)

// VaultProjectionAuthorityConfig supplies the dedicated projector listener and
// its independently installed current IAM reader.
type VaultProjectionAuthorityConfig struct {
	ACL                             *ACLFederation
	aclReader                       http.Handler
	Listener                        *http.Server
	Handler                         vaultgrant.ProjectionAuthorityHandlerConfig
	Subjects                        vaultgrant.ProjectionSubjectChecker
	NativeWorkloads                 *NativeWorkloadProjectionConfig
	WorkloadObservations            http.Handler
	BindProofEnrollment             func(reader vaultgrant.WorkloadEnrollmentReader, clusterID, audience, profileDigest string) error
	CNPGKindWriterFence             func(*store.Store) (CNPGKindWriterFenceHandlers, error)
	CNPGMigrationReadPeer           func(context.Context, *tls.ConnectionState) (bool, error)
	CNPGMigrationBrokerRecipientUID string
}

type CNPGKindWriterFenceHandlers struct {
	Fence, GuardState, CreateAudit, QualificationCapture http.Handler
	GuardReaderPin, QualificationVerifierPin             func() ([sha256.Size]byte, error)
}

func (c Config) openVaultProjectionAuthority(repository *store.Store, model vaultgrant.ModelReader, svc *service.Service) (*http.Server, error) {
	cfg, profile := c.VaultProjectionAuthority, c.Vault
	if cfg.Listener == nil || cfg.Listener.Handler != nil || profile.Protected == nil {
		return nil, errors.New("Vault projection authority requires a dedicated listener and protected Vault OAuth")
	}
	if cfg.BindProofEnrollment != nil && c.WorkloadEnrollment == nil {
		return nil, errors.New("Vault projection proof requires application workload enrollment")
	}
	if slices.Contains(cfg.Handler.CallerURIs, ScopedVaultProofCaller) || slices.Contains(cfg.Handler.CallerURIs, DeploymentVaultProofCaller) {
		return nil, errors.New("scoped Vault proof peers require dedicated route grants")
	}
	authority, err := vaultgrant.NewProjectionAuthority(vaultgrant.ProjectionAuthorityConfig{
		Profile: vaultgrant.Profile{AuthMode: profile.Transport.AuthMode, InstallationID: profile.InstallationID,
			KVMount: profile.Transport.KVMount, VaultProfileDigest: profile.ProfileDigest, VaultAudience: profile.Protected.Admission.Audience},
		ClientBindings: profile.Protected.ClientBindings, ModelRevision: c.Registration.ModelRevision, ModelDigest: c.Registration.ModelDigest,
		PendingIntents: repository, Published: repository, ProjectInventory: repository, HumanProjection: repository,
	}, repository, model, cfg.Subjects)
	if err != nil {
		return nil, fmt.Errorf("configure Vault projection authority: %w", err)
	}
	handlerConfig := cfg.Handler
	handlerConfig.ObserveUseDenial = func(ref string) {
		slog.Warn("Kaname denied workload use", "decision_ref", ref)
	}
	handlerConfig.WorkloadVaultNamespace = profile.Transport.Namespace
	if c.WorkloadEnrollment != nil {
		for _, enrollment := range handlerConfig.WorkloadEnrollments {
			if enrollment.Identity.ClusterID != c.WorkloadEnrollment.ClusterID {
				return nil, errors.New("Vault projection workload cluster must match the native enrollment profile")
			}
		}
		handlerConfig.NativeWorkloadAudience = c.WorkloadEnrollment.VaultAudience
		handlerConfig.NativeWorkloadEnrollments = repository
	}
	if svc.AssignmentsEnabled() {
		handlerConfig.WorkloadTargets = svc
	}
	if cfg.NativeWorkloads != nil {
		if c.WorkloadEnrollment == nil || !svc.AssignmentsEnabled() {
			return nil, errors.New("native workload projection requires application enrollment and Iori assignments")
		}
		resolver := c.nativeProjection(repository, svc)
		handlerConfig.NativeWorkloads, err = resolver.routes()
		if err != nil {
			return nil, err
		}
	}
	handler, err := vaultgrant.NewProjectionAuthorityHandler(authority, handlerConfig)
	if err != nil {
		return nil, fmt.Errorf("configure Vault projection authority listener: %w", err)
	}
	if cfg.ACL != nil {
		cfg.aclReader, err = vaultgrant.SplitFederatedProjectionReader(handler, vaultprojection.ACLCaller)
		if err != nil {
			return nil, err
		}
	} else if slices.Contains(cfg.Handler.CallerURIs, vaultprojection.ACLCaller) {
		return nil, errors.New("ACL controller requires Kaname federation")
	}
	listener := cfg.Listener.TLSConfig
	var peers []restrictedProjectionClient
	var serverLeaf *x509.Certificate
	if enrollment := c.DatabaseEnrollmentDirectory; enrollment != nil {
		if listener == nil || len(listener.Certificates) != 1 {
			return nil, errors.New("database enrollment requires the installed projection server leaf")
		}
		serverLeaf = listener.Certificates[0].Leaf
		if serverLeaf == nil || enrollment.ClientSPKI == ([sha256.Size]byte{}) || enrollment.ClientSPKI == sha256.Sum256(serverLeaf.RawSubjectPublicKeyInfo) {
			return nil, errors.New("database enrollment requires a separate pinned client key")
		}
		peers = append(peers, restrictedProjectionClient{uri: kindidentity.DatabaseEnrollmentDirectoryClientURI, pin: func() ([sha256.Size]byte, error) {
			return enrollment.ClientSPKI, nil
		}}, restrictedProjectionClient{uri: kindidentity.DatabaseWriterDirectoryClientURI, pin: func() ([sha256.Size]byte, error) {
			return enrollment.WriterSPKI, nil
		}})
	}
	if cfg.CNPGKindWriterFence != nil {
		if c.DatabaseEnrollmentDirectory == nil {
			return nil, errors.New("Kind CNPG writer guard requires the installed projection client CA")
		}
		routes, err := cfg.CNPGKindWriterFence(repository)
		if err != nil {
			return nil, fmt.Errorf("configure Kind CNPG writer fence on the API projection listener: %w", err)
		}
		peers = append(peers,
			restrictedProjectionClient{uri: dbordereffect.CNPGKindWriterGuardReaderURI, pin: routes.GuardReaderPin},
			restrictedProjectionClient{uri: dbordereffect.CNPGKindQualificationVerifierURI, pin: routes.QualificationVerifierPin})
		handler = kindCNPGWriterFenceRoutes(handler, routes)
	}
	if len(peers) != 0 {
		listener, err = configureRestrictedProjectionClients(listener, serverLeaf, c.DatabaseEnrollmentDirectory.ClientCA, peers...)
		if err != nil {
			return nil, err
		}
	}
	if cfg.BindProofEnrollment != nil {
		enrollment := c.WorkloadEnrollment
		if err := cfg.BindProofEnrollment(repository, enrollment.ClusterID, enrollment.VaultAudience, profile.ProfileDigest); err != nil {
			return nil, fmt.Errorf("configure Vault projection proof enrollment: %w", err)
		}
	}
	cfg.Listener.TLSConfig = listener
	cfg.Listener.Handler = workloadObservationRoutes(handler, cfg.WorkloadObservations)
	return cfg.Listener, nil
}

func validObservationPeer(leaf *x509.Certificate, path string) bool {
	switch path {
	case VaultProofPath:
		return ownerhttp.MatchesPeerURI(leaf, WorkloadObservationCaller) || scopedVaultProofPeer(leaf)
	case DeliveryObservationPath:
		return ownerhttp.MatchesPeerURI(leaf, DeliveryScopedGuardCaller) ||
			ownerhttp.MatchesPeerURI(leaf, DeliveryPlanCaller) ||
			ownerhttp.MatchesPeerURI(leaf, DeliveryProjectionCaller) ||
			ownerhttp.MatchesPeerURI(leaf, DeliveryProfileCaller) || ownerhttp.MatchesPeerURI(leaf, DeliveryScopedProfileCaller)
	default:
		return ownerhttp.MatchesPeerURI(leaf, WorkloadObservationCaller)
	}
}

func scopedVaultProofPeer(leaf *x509.Certificate) bool {
	return ownerhttp.MatchesPeerURI(leaf, ScopedVaultProofCaller) || ownerhttp.MatchesPeerURI(leaf, DeploymentVaultProofCaller)
}

func workloadObservationRoutes(base, observations http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
			leaf := r.TLS.PeerCertificates[0]
			if (r.URL.Path != DeliveryObservationPath && validObservationPeer(leaf, DeliveryObservationPath)) ||
				(r.URL.Path != VaultProofPath && scopedVaultProofPeer(leaf)) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		switch r.URL.Path {
		case WorkloadObservationPath, DatabaseLoginPath, VaultProofPath, DeliveryObservationPath:
		default:
			base.ServeHTTP(w, r)
			return
		}
		if observations == nil || r.RequestURI != r.URL.Path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		state := r.TLS
		if state == nil || state.Version < tls.VersionTLS13 || !ownerhttp.PeerValidAt(*state, time.Now()) ||
			!validObservationPeer(state.PeerCertificates[0], r.URL.Path) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		observations.ServeHTTP(w, r)
	})
}

func kindCNPGWriterFenceRoutes(base http.Handler, routes CNPGKindWriterFenceHandlers) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == dbordereffect.CNPGKindWriterGuardStatePath:
			routes.GuardState.ServeHTTP(w, r)
		case r.URL.Path == dbordereffect.CNPGKindCreateAuditStatePath:
			routes.CreateAudit.ServeHTTP(w, r)
		case r.URL.Path == dbordereffect.CNPGKindQualificationStatePath:
			routes.QualificationCapture.ServeHTTP(w, r)
		case r.TLS != nil && len(r.TLS.PeerCertificates) != 0 &&
			(ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], dbordereffect.CNPGKindWriterGuardReaderURI) ||
				ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], dbordereffect.CNPGKindQualificationVerifierURI)):
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == dbordereffect.CNPGKindWriterFencePath:
			routes.Fence.ServeHTTP(w, r)
		default:
			base.ServeHTTP(w, r)
		}
	})
}

func (c Config) nativeProjection(repository *store.Store, svc *service.Service) nativeWorkloadProjection {
	cfg := c.VaultProjectionAuthority
	return nativeWorkloadProjection{
		config: *cfg.NativeWorkloads, installationID: c.Vault.InstallationID, cluster: c.WorkloadEnrollment.ClusterID,
		audience: c.WorkloadEnrollment.VaultAudience, assignments: svc, enrollments: repository, subjects: cfg.Subjects,
		historyStore: repository,
	}
}
