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
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
)

// DatabaseOrderMetadataRuntime serves database metadata through enrolled mTLS
// peers. Set ResolveScope for registered Environments resolved per request.
// In that mode Registry pins only the installation ID and shared Vault
// endpoint. Otherwise Database and Registry pin a single Environment.
// PrimaryKVMount identifies the separate Secret and Config mount.
type DatabaseOrderMetadataRuntime struct {
	Database       Database
	Registry       dborderowner.Config
	ResolveScope   DatabaseMetadataScopeResolver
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

// RunDatabaseOrderMetadataOwner starts one protected listener. An installed
// single-scope reader must pass readiness before the listener binds; a dynamic
// reader validates its enrollment and live WAL on the selected scope.
func RunDatabaseOrderMetadataOwner(ctx context.Context, config DatabaseOrderMetadataRuntime) error {
	deadline := time.Now().Add(config.startupBudget())
	server, release, err := openDatabaseOrderMetadataOwner(ctx, config)
	if err != nil {
		return err
	}
	defer release()
	startup, cancel := context.WithDeadline(ctx, deadline)
	listener, err := (&net.ListenConfig{}).Listen(startup, "tcp", server.Addr)
	cancel()
	if err != nil {
		return errors.New("could not bind the database order metadata listener")
	}
	return apiserver.ServeBoundOwner(ctx, listener, server, "database order metadata")
}

func (config DatabaseOrderMetadataRuntime) startupBudget() time.Duration {
	if config.StartupTimeout == 0 {
		return 8 * time.Second
	}
	return config.StartupTimeout
}

// The shared proxy opens all of its listeners before exposing any of them.
func openDatabaseOrderMetadataOwner(ctx context.Context, config DatabaseOrderMetadataRuntime) (_ *http.Server, _ func(), err error) {
	registry := config.Registry
	if ctx == nil || config.WAL == nil || config.Timeout < 0 || config.StartupTimeout < 0 ||
		!config.validGrantProfile() || !readOnlyDatabaseMetadataRegistry(registry) {
		return nil, nil, errors.New("database order metadata requires read-only registry and grant profiles")
	}
	timeout := config.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}

	peers := slices.Clone(config.Peers)
	server, err := databaseOrderMetadataListener(config.Listen, peers, timeout)
	if err != nil {
		return nil, nil, err
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }

	roots, err := LoadRoots(config.OpenBaoCAFile)
	if err != nil {
		return nil, nil, err
	}
	readers := databaseMetadataReaders{roots: roots, wal: config.WAL, timeout: timeout,
		declaration: config.Declaration, workload: config.Workload}
	var closeReader func()
	release := sync.OnceFunc(func() {
		if closeReader != nil {
			closeReader()
		}
		if readers.clients != nil {
			_ = readers.clients.close()
		}
	})
	defer func() {
		if err != nil {
			release()
		}
	}()
	if config.Registered != nil {
		readers.registered = *config.Registered
		readers.registered.Workloads = slices.Clone(config.Registered.Workloads)
		readers.clients, err = readers.registered.open(server.TLSConfig, peers, timeout)
		if err != nil {
			return nil, nil, err
		}
	}

	startup, cancel := context.WithTimeout(ctx, config.startupBudget())
	defer cancel()
	routes := referencemeta.DatabaseOwnerConfig{
		InstallationID: registry.Scope.InstallationID, Peers: peers, Timeout: timeout, EnvironmentScoped: registry.EnvironmentScoped,
	}
	if config.ResolveScope != nil {
		dispatch := &databaseMetadataDispatch{installation: routes.InstallationID, vault: registry.Vault, environmentScoped: registry.EnvironmentScoped, primaryMount: config.PrimaryKVMount,
			slots: make(chan struct{}, databaseMetadataConcurrentScopes), resolve: config.ResolveScope, open: readers.openDynamic}
		if registry.EnvironmentScoped {
			dispatch.preflight, err = dborderowner.NewEnvironmentOffers(dborderowner.EnvironmentOfferConfig{
				InstallationID: routes.InstallationID, DeclarationPeers: readers.clients.declarations,
				CheckSubject: readers.clients.iam.CheckSubject, Registered: readers.clients.environment,
				Ready: readers.registered.offerReady, Probe: readers.registered.Probe,
			})
			if err != nil {
				return nil, nil, err
			}
		}
		routes.Declaration, routes.Workload, routes.Offers = dispatch, dispatch, dispatch
	} else {
		database, err := config.Database.Load()
		if err != nil {
			return nil, nil, err
		}
		a, err := readers.open(startup, DatabaseMetadataScope{
			Registry: registry, Database: database, Probe: readers.registered.Probe, Issue: config.Issue,
		}, true)
		if err != nil {
			return nil, nil, err
		}
		closeReader = a.close
		routes.Declaration, routes.Workload, routes.Offers = a.declaration, a.workload, a.offers
	}
	if routes.Workload != nil {
		routes.Vault = registry.Vault
		routes.Vault.KVMount = config.PrimaryKVMount
		routes.Mounts = []string{registry.Vault.KVMount}
	}
	server.Handler, err = databaseOrderMetadataRoutes(routes)
	if err != nil {
		return nil, nil, err
	}
	return server, release, nil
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
