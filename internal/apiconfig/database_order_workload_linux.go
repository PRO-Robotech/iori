//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// DatabaseWorkloadRuntime binds the launch Guard and its metadata authority
// to the same installation. The broker rechecks the federated principal before cert login.
type DatabaseWorkloadRuntime struct {
	ComponentID      string
	Registration     DatabaseRegistrationRuntime
	MetadataListen   ControllerListener
	MetadataPeers    []referencemeta.DatabaseOwnerPeer
	MetadataVerifier ReadOwner
	Provider         OpenDatabaseProviderSession
	DataProfile      OpenDatabaseDataProfile

	qualificationIssuer *databaseQualificationIssuerEnrollment
	orderAdmission      *databaseAdmissionProfile
	leasePublicKeyFile  string
	networkAccess       bool
}

type databaseWorkloadOpen struct {
	runtime DatabaseWorkloadRuntime
	server  *http.Server
	release func()
}

// OpenDatabaseWorkloadListeners prepares both proxy listeners with a shared
// observation and attempt ledger. The caller binds both before serving.
func OpenDatabaseWorkloadListeners(ctx context.Context, path string, config DatabaseWorkloadRuntime) (guard, metadata *http.Server, release func(), err error) {
	cfg, err := loadVaultWorkloadRouteConfiguration(path)
	if err != nil {
		return nil, nil, nil, err
	}
	return openLoadedDatabaseWorkloadListeners(ctx, cfg, config)
}

func openLoadedDatabaseWorkloadListeners(ctx context.Context, cfg vaultWorkloadRouteConfiguration, config DatabaseWorkloadRuntime) (guard, metadata *http.Server, release func(), err error) {
	if config.Provider == nil || config.DataProfile == nil || config.Registration.ResolveWorkload != nil ||
		config.Registration.Probe == nil || config.Registration.offerReady != nil || len(config.Registration.Workloads) != 0 {
		return nil, nil, nil, dborderowner.ErrInvalid
	}
	pending := &databaseWorkloadOpen{runtime: config}
	guard, closeGuard, err := openLoadedVaultWorkloadRoute(ctx, cfg, nil, nil, pending)
	if err != nil {
		return nil, nil, nil, err
	}
	release = sync.OnceFunc(func() {
		if pending.release != nil {
			pending.release()
		}
		closeGuard()
	})
	if pending.server == nil || pending.release == nil || pending.server.Addr == guard.Addr {
		release()
		return nil, nil, nil, dborderowner.ErrInvalid
	}
	guard.TLSConfig.MinVersion = tls.VersionTLS13
	pending.server.TLSConfig.MinVersion = tls.VersionTLS13
	return guard, pending.server, release, nil
}

func (p *databaseWorkloadOpen) open(ctx context.Context, cfg vaultWorkloadRouteConfiguration, o *nativeWorkloadObservation,
	primary vaultpath.Config, base http.Handler, newAuthority func(workloadgrant.Approval) (vaultpath.Authority, func(), error),
	ledger vaultpath.AttemptConsumer, wal store.WALAuthority,
) (http.Handler, error) {
	if o == nil || primary.Endpoint != o.endpoint || primary.Endpoint.Namespace != "" || len(o.config.DatabaseMounts) != 1 ||
		!workloaddelivery.ValidDatabaseMounts(o.endpoint, o.config.DatabaseMounts) || primary.OpenBao == nil || base == nil {
		return nil, dborderowner.ErrInvalid
	}
	db := o.endpoint
	db.KVMount = o.config.DatabaseMounts[0]
	runtime := p.runtime
	read, err := o.databaseMetadataTargets(runtime.ComponentID)
	if err != nil {
		return nil, err
	}
	registration := runtime.Registration
	offer := &databaseOfferReadiness{}
	registration.offerReady = func(ctx context.Context) error {
		_, err := offer.read(ctx)
		return err
	}
	registration.Probe = offer.boundProbe(registration.Probe)
	checkDirectory := func(ctx context.Context) (time.Time, error) {
		db, err := cfg.Database.Load()
		if err != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		directory, err := databaseOrderComponentLogin(db, databaseOrderDirectory)
		if err != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		deadline, _ := ctx.Deadline()
		return deadline, dborderowner.ConfirmScopeDirectoryReadiness(ctx, directory, wal)
	}
	registration.ResolveWorkload, err = o.databaseMetadataWorkloadResolver(runtime.ComponentID, db, read)
	if err != nil {
		return nil, err
	}
	directory := databaseMetadataDirectory{primary: o.endpoint, mount: db.KVMount, component: runtime.ComponentID, targetID: o.config.TargetID,
		cluster: o.cluster, load: cfg.Database, wal: wal, read: read, provider: runtime.Provider}
	budget := cfg.Timeout.Value()
	verifier, err := loadWorkloadOwnerTransport(runtime.MetadataVerifier, budget)
	if err != nil {
		return nil, err
	}
	metadata, err := referencemeta.NewDatabaseWorkloadClient(referencemeta.DatabaseWorkloadConfig{
		InstallationID: o.installation, Vault: o.endpoint, Mounts: []string{db.KVMount}, Owner: verifier, EnvironmentScoped: true})
	if err != nil {
		return nil, err
	}
	broker := databaseDataBroker{installation: o.installation, directory: directory, observe: metadata.ReadWorkloadBindingsWithExpiry, open: runtime.DataProfile,
		roots: primary.RootCAs, timeout: budget}
	data, err := dborderowner.NewOpenBaoDatabaseDataReader(dborderowner.OpenBaoDatabaseDataReaderConfig{
		InstallationID: o.installation, Vault: db, RootCAs: primary.RootCAs, Timeout: budget, Issue: broker.issue})
	if err != nil {
		return nil, err
	}
	network, err := openCNPGWorkloadNetwork(ctx, runtime, directory, metadata, o)
	if err != nil {
		return nil, err
	}
	var keepNetwork bool
	defer func() {
		if !keepNetwork && network != nil {
			network.stop()
		}
	}()
	gate := databaseGuard{primary: o.endpoint, mount: db.KVMount, plan: o.databaseApprovedPlan,
		observe: metadata.ReadWorkloadBindingsWithExpiry, read: data.Read, network: network}
	// The logical routes share the sender identity and mTLS listener. There
	// is no application JWT login on the database branch.
	proof, err := cfg.workloadVerifier(db)
	if err != nil {
		return nil, err
	}
	route := primary
	route.Endpoint, route.OpenBao = db, nil
	guard, err := vaultpath.NewNativeDatabaseWorkloadHandler(route, proof, o.guardResolver(db), newAuthority, ledger, gate.authorize)
	if err != nil {
		return nil, err
	}
	p.server, p.release, err = openDatabaseOrderMetadataOwner(ctx, DatabaseOrderMetadataRuntime{
		Registry:     dborderowner.Config{Scope: dborderowner.Scope{InstallationID: o.installation}, Vault: db, EnvironmentScoped: true},
		ResolveScope: directory.resolve, WAL: wal, Listen: runtime.MetadataListen, Peers: runtime.MetadataPeers,
		OpenBaoCAFile: cfg.Vault.CAFile, PrimaryKVMount: o.endpoint.KVMount, Registered: &registration, Timeout: budget,
	})
	if err != nil {
		return nil, err
	}
	if issuer := runtime.qualificationIssuer; issuer != nil {
		if err := issuer.mount(p.server, o, runtime.ComponentID, runtime.MetadataPeers, read, wal); err != nil {
			p.release()
			p.release = nil
			return nil, err
		}
	}
	if c := runtime.orderAdmission; c != nil {
		admission, err := c.open(o, directory, runtime.qualificationIssuer, runtime.leasePublicKeyFile)
		if err == nil {
			err = admission.mount(p.server, runtime.MetadataPeers)
		}
		if err != nil {
			p.release()
			p.release = nil
			return nil, err
		}
	}
	if network != nil {
		release := p.release
		p.release = sync.OnceFunc(func() {
			network.stop()
			release()
		})
		keepNetwork = true
	}
	observe, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		offer.run(observe, checkDirectory, nil)
	}()
	release := p.release
	p.release = sync.OnceFunc(func() {
		stop()
		<-done
		release()
	})
	return workloadMountHandler{primary: base, database: guard, prefix: "/v1/" + db.KVMount + "/data/"}, nil
}

// Avoid ServeMux's path rewriting. The selected verifier compares the
// original request URI with the literal signed mount, path and KV version.
type workloadMountHandler struct {
	primary, database http.Handler
	prefix            string
}

func (h workloadMountHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, h.prefix) {
		h.database.ServeHTTP(w, r)
		return
	}
	h.primary.ServeHTTP(w, r)
}
