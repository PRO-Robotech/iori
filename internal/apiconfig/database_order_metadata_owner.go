// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
)

// DatabaseOrderMetadataRuntime serves one Environment's published database
// binding metadata with a scoped read-only PostgreSQL login. Each enabled
// route requires its own enrolled peers and an independent grant authority.
// Database uses a login enrolled in iori_db_order_metadata. The OpenBao
// issuer grants short-lived access to exact KV v2 subkeys. PrimaryKVMount
// identifies the separate Secret and Config mount for the workload route.
type DatabaseOrderMetadataRuntime struct {
	Database       Database
	Registry       dborderowner.Config
	WAL            store.WALAuthority
	Listen         ControllerListener
	Peers          []referencemeta.DatabaseOwnerPeer
	OpenBaoCAFile  string
	PrimaryKVMount string
	Issue          dborderowner.IssueOpenBaoBindingCredential
	Registered     *DatabaseRegistrationRuntime
	Declaration    referencemeta.DatabaseDeclarationAuthority
	Workload       dborderowner.ApproveDatabaseWorkload
	Timeout        time.Duration
	StartupTimeout time.Duration
}

// RunDatabaseOrderMetadataOwner opens the read side and confirms its registry
// and WAL enrollment before binding the protected metadata listener.
func RunDatabaseOrderMetadataOwner(ctx context.Context, config DatabaseOrderMetadataRuntime) error {
	registry := config.Registry
	if config.WAL == nil || config.Timeout < 0 || config.StartupTimeout < 0 ||
		!config.validGrantProfile() ||
		registry.VerifyAdmission != nil || registry.VerifyResources != nil || registry.VerifyPublication != nil {
		return errors.New("database order metadata requires read-only registry and grant profiles")
	}
	timeout, startupTimeout := config.Timeout, config.StartupTimeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	if startupTimeout == 0 {
		startupTimeout = 8 * time.Second
	}

	peers := slices.Clone(config.Peers)
	server, err := databaseOrderMetadataListener(config.Listen, peers, timeout)
	if err != nil {
		return err
	}
	database, err := config.Database.Load()
	if err != nil {
		return err
	}
	roots, err := LoadRoots(config.OpenBaoCAFile)
	if err != nil {
		return err
	}
	observe, err := dborderowner.NewOpenBaoDatabaseBindingObserver(dborderowner.OpenBaoDatabaseBindingConfig{
		Scope: registry.Scope, Vault: registry.Vault, VaultPathPrefix: registry.VaultPathPrefix,
		RootCAs: roots, Timeout: timeout, Issue: config.Issue,
	})
	if err != nil {
		return err
	}

	startup, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	reader, err := dborderowner.OpenMetadataReader(startup, database, registry, config.WAL)
	if err != nil {
		return err
	}
	defer reader.Close()
	routes := referencemeta.DatabaseOwnerConfig{
		InstallationID: registry.Scope.InstallationID, Peers: peers, Timeout: timeout,
	}
	if config.Registered != nil {
		clients, err := config.Registered.open(server.TLSConfig, peers)
		if err != nil {
			return err
		}
		defer clients.close()
		authority, offers, err := clients.metadata(*config.Registered, registry, reader, observe, timeout)
		if err != nil {
			return err
		}
		routes.Declaration, routes.Workload, routes.Offers = authority, authority, offers
	} else {
		authority, err := reader.Metadata(config.Declaration, config.Workload, observe)
		if err != nil {
			return err
		}
		if config.Declaration != nil {
			routes.Declaration = authority
		}
		if config.Workload != nil {
			routes.Workload = authority
		}
	}
	if routes.Workload != nil {
		routes.Vault = registry.Vault
		routes.Vault.KVMount = config.PrimaryKVMount
		routes.Mounts = []string{registry.Vault.KVMount}
	}
	server.Handler, err = databaseOrderMetadataRoutes(routes)
	if err != nil {
		return err
	}
	if err := reader.ConfirmReadiness(startup); err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(startup, "tcp", server.Addr)
	if err != nil {
		return errors.New("could not bind the database order metadata listener")
	}
	cancel()
	return apiserver.ServeBoundOwner(ctx, listener, server, "database order metadata")
}

func databaseOrderMetadataListener(listen ControllerListener, peers []referencemeta.DatabaseOwnerPeer, timeout time.Duration) (*http.Server, error) {
	server, err := ownerListener(listen, "database order metadata", timeout)
	if err != nil {
		return nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) {
		return nil, errors.New("database order metadata server requires an exact SPIFFE identity")
	}
	serverKey := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	serverURI := leaf.URIs[0].String()
	for _, peer := range peers {
		if peer.URI == serverURI || peer.SPKISHA256 == serverKey {
			return nil, errors.New("database order metadata requires separate server and client identities")
		}
	}
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
			return errors.New("database order metadata peer chain is unavailable")
		}
		caller := state.PeerCertificates[0]
		key := sha256.Sum256(caller.RawSubjectPublicKeyInfo)
		for _, peer := range peers {
			if peer.SPKISHA256 == key && ownerhttp.MatchesPeerURI(caller, peer.URI) &&
				(peer.Role == referencemeta.DatabaseDeclarationRole || state.Version == tls.VersionTLS13) {
				return nil
			}
		}
		return errors.New("database order metadata peer differs from the enrolled client profile")
	}
	server.ReadHeaderTimeout = min(server.ReadHeaderTimeout, timeout)
	server.ReadTimeout = timeout
	server.WriteTimeout = 2 * timeout
	return server, nil
}

func databaseOrderMetadataRoutes(config referencemeta.DatabaseOwnerConfig) (http.Handler, error) {
	handler, err := referencemeta.NewDatabaseOwnerHandler(config)
	if err != nil {
		return nil, err
	}
	declaration, workload := config.Declaration != nil, config.Workload != nil
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.RequestURI()
		if (declaration && path == referencemeta.DatabasePath) || (workload && path == referencemeta.DatabaseWorkloadPath) {
			handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	}), nil
}
