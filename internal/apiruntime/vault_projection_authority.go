// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

// VaultProjectionAuthorityConfig supplies the dedicated projector listener and
// its independently installed current IAM reader.
type VaultProjectionAuthorityConfig struct {
	Listener            *http.Server
	Handler             vaultgrant.ProjectionAuthorityHandlerConfig
	Subjects            vaultgrant.ProjectionSubjectChecker
	NativeWorkloads     *NativeWorkloadProjectionConfig
	CNPGKindWriterFence func(*store.Store) (http.Handler, error)
}

func (c Config) openVaultProjectionAuthority(repository *store.Store, model vaultgrant.ModelReader, svc *service.Service) (*http.Server, error) {
	cfg, profile := c.VaultProjectionAuthority, c.Vault
	if cfg.Listener == nil || cfg.Listener.Handler != nil || profile.Protected == nil {
		return nil, errors.New("Vault projection authority requires a dedicated listener and protected Vault OAuth")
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
	cfg.Listener.Handler = handler
	listener := cfg.Listener.TLSConfig
	var serverLeaf *x509.Certificate
	if enrollment := c.DatabaseEnrollmentDirectory; enrollment != nil {
		if listener == nil || len(listener.Certificates) != 1 {
			return nil, errors.New("database enrollment requires the installed projection server leaf")
		}
		serverLeaf = listener.Certificates[0].Leaf
		if serverLeaf == nil || enrollment.ClientSPKI == ([sha256.Size]byte{}) || enrollment.ClientSPKI == sha256.Sum256(serverLeaf.RawSubjectPublicKeyInfo) {
			return nil, errors.New("database enrollment requires a separate pinned client key")
		}
	}
	if cfg.CNPGKindWriterFence != nil {
		fence, err := cfg.CNPGKindWriterFence(repository)
		if err != nil {
			return nil, fmt.Errorf("configure Kind CNPG writer fence on the API projection listener: %w", err)
		}
		cfg.Listener.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == dbordereffect.CNPGKindWriterFencePath {
				fence.ServeHTTP(w, r)
				return
			}
			handler.ServeHTTP(w, r)
		})
	}
	if enrollment := c.DatabaseEnrollmentDirectory; enrollment != nil {
		listener, err = configureRestrictedProjectionClients(listener, serverLeaf, enrollment.ClientCA,
			restrictedProjectionClient{uri: kindidentity.DatabaseEnrollmentDirectoryClientURI, pin: func() ([sha256.Size]byte, error) {
				return enrollment.ClientSPKI, nil
			}})
		if err != nil {
			return nil, err
		}
		cfg.Listener.TLSConfig = listener
	}
	return cfg.Listener, nil
}

func (c Config) nativeProjection(repository *store.Store, svc *service.Service) nativeWorkloadProjection {
	cfg := c.VaultProjectionAuthority
	return nativeWorkloadProjection{
		config: *cfg.NativeWorkloads, installationID: c.Vault.InstallationID, cluster: c.WorkloadEnrollment.ClusterID,
		audience: c.WorkloadEnrollment.VaultAudience, assignments: svc, enrollments: repository, subjects: cfg.Subjects,
		historyStore: repository,
	}
}
