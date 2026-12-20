//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (p AssignmentDatabaseAdmissionProvider) load(registry dborderbridge.InstallationRegistry, settings dborderproof.Settings,
	reserved []string,
) (loadedAssignmentDatabaseAdmissionProvider, error) {
	var empty loadedAssignmentDatabaseAdmissionProvider
	callerPin, err := p.AdmissionPeer.fingerprint()
	if err != nil || store.Address(p.AdmissionPeer.Address) != settings.Scope.Address {
		return empty, dborderowner.ErrInvalid
	}
	paths := []string{p.Owner.TLS.CertificateFile, p.Owner.TLS.KeyFile}
	if p.ServingPinsDirectory == "" {
		paths = append(paths, p.ServingCertificateFile)
	}
	if !p.Enrollment.Valid() || !jwsv1.ValidJTI(settings.NamespaceUID) ||
		!validDatabaseMetadataScope(settings.Scope) || !distinctAssignmentDatabaseFiles(reserved, paths...) {
		return empty, dborderowner.ErrInvalid
	}
	transport, peers, err := loadControllerEndpoint(p.Owner, dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if peers.ClientURI != p.AdmissionPeer.PeerURI || sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) != callerPin {
		return empty, dborderowner.ErrDenied
	}
	var pin [sha256.Size]byte
	if p.ServingPinsDirectory == "" {
		pin, err = ownerFingerprint(p.PeerSPKISHA256)
		if err != nil || pin == ([sha256.Size]byte{}) || p.ServingCertificateFile == p.Owner.TLS.CAFile {
			return empty, dborderowner.ErrInvalid
		}
		if err := pinAssignmentDatabaseServingLeaf(&transport, p.ServingCertificateFile, pin); err != nil {
			return empty, err
		}
	} else {
		if p.ServingCertificateFile != "" || p.PeerSPKISHA256 != "" {
			return empty, dborderowner.ErrInvalid
		}
		server, err := loadDatabaseServerEnrollment(p.ServingPinsDirectory, "iori-controller-database-provider-server", transport.Origin, transport.PeerURI)
		if err != nil || !transport.RootCAs.Equal(server.roots) {
			return empty, dborderowner.ErrDenied
		}
		pin, transport.RootCAs = server.pin, server.roots
	}
	read, err := newDatabaseProviderProfileClient(registry.InstallationID, transport)
	if err != nil {
		return empty, dborderowner.ErrInvalid
	}
	return loadedAssignmentDatabaseAdmissionProvider{transport: transport, serverPin: pin,
		confirm: func(ctx context.Context, binding dborderbridge.InstallationScopeBinding) (time.Time, error) {
			selection := DatabaseProviderSelection{
				Scope: binding.Scope, ClusterID: binding.ClusterID, TargetID: registry.Workload.TargetID,
				ComponentID: registry.Workload.ComponentID, AssignmentGeneration: binding.Generation,
				SpecRevision: binding.Revision, SpecDigest: binding.SpecDigest, ServiceAccountID: binding.ServiceAccountID,
				ClientID: binding.ClientID, Vault: settings.Vault,
			}
			profile, err := read(ctx, selection)
			switch {
			case ctx.Err() != nil:
				return time.Time{}, dborderowner.ErrUnavailable
			case errors.Is(err, dborderowner.ErrNotFound):
				return time.Time{}, nil
			case err != nil:
				return time.Time{}, dborderowner.ErrUnavailable
			case profile.ProviderNamespaceUID != settings.NamespaceUID || profile.Enrollment != p.Enrollment:
				return time.Time{}, nil
			}
			return profile.ValidUntil, nil
		},
	}, nil
}

func (p AssignmentDatabaseAdmissionProviderPeer) checkTLS(server *http.Server, metadata NativeDatabaseProviderRuntime) error {
	pin, err := p.pin(metadata)
	if err != nil {
		return err
	}
	config := server.TLSConfig
	serving := config.Certificates[0].Leaf
	if ownerhttp.MatchesPeerURI(serving, p.PeerURI) || sha256.Sum256(serving.RawSubjectPublicKeyInfo) == pin {
		return dborderowner.ErrDenied
	}
	verifyMetadata := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && databaseOwnerPeerIdentity(p.PeerURI, pin, &state) {
			return nil
		}
		return verifyMetadata(state)
	}
	return nil
}

func (p AssignmentDatabaseAdmissionProviderPeer) restrict(installation string, metadata NativeDatabaseProviderRuntime,
	probe dborderowner.DatabaseProviderProbe, read databaseProviderProfileRead, metadataRoutes http.Handler,
) (http.Handler, error) {
	pin, err := p.pin(metadata)
	if err != nil {
		return nil, err
	}
	scope := dborderowner.Scope{InstallationID: installation, Address: store.Address(p.Address)}
	if !validDatabaseMetadataScope(scope) {
		return nil, dborderowner.ErrInvalid
	}
	peer := NativeDatabaseProviderRuntime{PeerURI: p.PeerURI, PeerSPKI: pin}
	admissionRoutes, err := databaseProviderDirectoryHandler(installation, peer, probe, func(ctx context.Context, selection DatabaseProviderSelection) (databaseProviderProfile, error) {
		if selection.Scope != scope {
			return databaseProviderProfile{}, dborderowner.ErrDenied
		}
		return read(ctx, selection)
	})
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if databaseOwnerPeerIdentity(peer.PeerURI, peer.PeerSPKI, r.TLS) {
			if r.RequestURI != databaseProviderProfilePath {
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			admissionRoutes.ServeHTTP(w, r)
			return
		}
		metadataRoutes.ServeHTTP(w, r)
	}), nil
}
