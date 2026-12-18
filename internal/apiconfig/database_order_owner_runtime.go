// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// NativeDatabaseOrderRuntime is the write-side process of an external database
// provider. Its webhook and polling worker use the same enrolled order fence.
// Qualification, metadata readers, and Iori's API have separate lifetimes.
type NativeDatabaseOrderRuntime struct {
	Owner            dborderbridge.NativeOwnerConfig
	Admission        ControllerListener
	OrderAdmission   *ownerhttp.Config // The separate signer for durable order admission.
	Provider         *NativeDatabaseProviderRuntime
	GuardConfigFile  string // Trusted writer guard configuration, or supply Owner.CNPG.Guard.
	PollInterval     time.Duration
	DiscoveryTimeout time.Duration
	ReconcileTimeout time.Duration
}

// RunNativeDatabaseOrderOwner joins the installed native owner, its protected
// kube-apiserver webhook and the bounded worker for the configured Environment.
// Before effects can run it acquires the webhook's address. Source fluctuations
// do not terminate the process or create a retry of a native physical write.
func RunNativeDatabaseOrderOwner(ctx context.Context, config NativeDatabaseOrderRuntime) error {
	if config.PollInterval <= 0 || config.DiscoveryTimeout <= 0 || config.ReconcileTimeout <= 0 {
		return errors.New("database order owner requires explicit positive polling and operation durations")
	}
	if err := config.loadOrderAdmission(); err != nil {
		return err
	}
	if err := config.loadWriterGuard(); err != nil {
		return err
	}
	server, err := databaseOrderAdmissionListener(config)
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", server.Addr)
	if err != nil {
		return errors.New("could not bind the database order admission listener")
	}
	defer listener.Close()
	var owner *dborderbridge.NativeOwner
	var providerServer *http.Server
	var providerListener net.Listener
	if config.Provider != nil {
		provider := *config.Provider
		providerServer, err = databaseProviderProbeListener(provider)
		if err != nil {
			return err
		}
		providerListener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", providerServer.Addr)
		if err != nil {
			return errors.New("could not bind the database provider probe listener")
		}
		defer providerListener.Close()
		var probe dborderowner.DatabaseProviderProbe
		owner, probe, err = dborderbridge.OpenNativeOwnerWithProviderProbe(ctx, config.Owner, provider.Probe)
		providerServer.Handler = databaseProviderProbeHandler(provider, config.Owner.Registry.Scope, probe)
	} else {
		owner, err = dborderbridge.OpenNativeOwner(ctx, config.Owner)
	}
	if err != nil {
		return err
	}
	defer owner.Close()
	server.Handler = owner.Admission
	group, running := errgroup.WithContext(ctx)
	group.Go(func() error { return apiserver.ServeBoundOwner(running, listener, server, "database order admission") })
	if providerServer != nil {
		group.Go(func() error {
			return apiserver.ServeBoundOwner(running, providerListener, providerServer, "database provider probe")
		})
	}
	group.Go(func() error {
		runDatabaseOrderPoll(running, owner.Coordinator, config)
		return nil
	})
	return group.Wait()
}

func (config *NativeDatabaseOrderRuntime) loadOrderAdmission() error {
	if config.OrderAdmission == nil {
		if config.Owner.Admission == nil {
			return errors.New("database order owner requires an enrolled order admission authority")
		}
		return nil
	}
	if config.Owner.Admission != nil {
		return errors.New("database order owner received multiple order admission authorities")
	}
	client, err := newDatabaseOrderAdmissionClient(config.Owner.Registry.Scope, config.Owner.ControllerID, *config.OrderAdmission)
	if err != nil {
		return err
	}
	config.Owner.Admission = client
	return nil
}

func (config *NativeDatabaseOrderRuntime) loadWriterGuard() error {
	cnpg := &config.Owner.CNPG
	if config.GuardConfigFile == "" {
		if cnpg.Guard == nil {
			return errors.New("database order owner requires an enrolled CNPG writer guard")
		}
		return nil
	}
	if cnpg.Guard != nil {
		return errors.New("database order owner received multiple CNPG writer guards")
	}
	guard, err := loadNativeCNPGWriterGuard(config.GuardConfigFile, *cnpg)
	if err != nil {
		return err
	}
	cnpg.Guard = guard
	return nil
}

func databaseOrderAdmissionListener(config NativeDatabaseOrderRuntime) (*http.Server, error) {
	peer := config.Owner.CNPG.Admission
	if !ownerhttp.ValidPeerURI(peer.APIServerURI) || peer.APIServerSPKI == ([sha256.Size]byte{}) {
		return nil, errors.New("database order admission requires an enrolled API server URI and SPKI")
	}
	server, err := ownerListener(config.Admission, "database order admission", 5*time.Second)
	if err != nil {
		return nil, err
	}
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return errors.New("database order admission peer chain is unavailable")
		}
		leaf := state.PeerCertificates[0]
		if !ownerhttp.MatchesPeerURI(leaf, peer.APIServerURI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != peer.APIServerSPKI {
			return errors.New("database order admission peer differs from the enrolled API server")
		}
		return nil
	}
	return server, nil
}

type databaseOrderCoordinator interface {
	Discover(context.Context) ([]dborderbridge.SourceOrder, error)
	Reconcile(context.Context, string) (dborderbridge.Result, error)
}

func runDatabaseOrderPoll(ctx context.Context, owner databaseOrderCoordinator, config NativeDatabaseOrderRuntime) {
	cnpg := config.Owner.CNPG
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, config.DiscoveryTimeout)
		validUntil, err := cnpg.Guard.Confirm(read, cnpg.Writer.Namespace, cnpg.Writer.Writer)
		confirmed := err == nil && read.Err() == nil && time.Now().Before(validUntil)
		cancel()
		if confirmed {
			pollDatabaseOrders(ctx, owner, config)
		} else if ctx.Err() == nil {
			slog.Warn("database order admission guard unavailable")
		}
		timer := time.NewTimer(config.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func pollDatabaseOrders(ctx context.Context, owner databaseOrderCoordinator, config NativeDatabaseOrderRuntime) {
	read, cancel := context.WithTimeout(ctx, config.DiscoveryTimeout)
	orders, err := owner.Discover(read)
	cancel()
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, dborderowner.ErrDenied) {
			slog.Warn("database order discovery unavailable")
		}
		return
	}
	for _, order := range orders {
		if ctx.Err() != nil {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, config.ReconcileTimeout)
		// Reconcile resolves its own current target and does its own WAL reads.
		// The poll result only provides the request ID to revisit this cycle.
		_, err := owner.Reconcile(attempt, order.Key.RequestID)
		cancel()
		if ctx.Err() == nil && err != nil && !errors.Is(err, dborderowner.ErrNotFound) && !errors.Is(err, dborderowner.ErrDenied) {
			slog.Warn("database order reconcile pending")
		}
	}
}
