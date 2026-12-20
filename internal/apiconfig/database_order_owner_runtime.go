// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// NativeDatabaseOrderRuntime is the write-side process of an external database
// provider. Its webhook and polling worker use the same enrolled order fence.
// Qualification, metadata readers, and Iori's API have separate lifetimes.
type NativeDatabaseOrderRuntime struct {
	Owner          dborderbridge.NativeOwnerConfig
	Admission      ControllerListener // Uses only the serving address, certificate and key.
	OrderAdmission *ownerhttp.Config  // The separate signer for durable order admission.
	Provider       *NativeDatabaseProviderRuntime
	// ProviderProbe supplies scoped native observations for an installation
	// directory. The installation owns the listener and writer registration.
	ProviderProbe    *dborderbridge.NativeDatabaseProviderProbeConfig
	GuardConfigFile  string // Trusted writer guard configuration, or supply Owner.CNPG.Guard.
	PollInterval     time.Duration
	DiscoveryTimeout time.Duration
	ReconcileTimeout time.Duration

	tenantMetrics *dbordereffect.CNPGTenantMetricsScrapes
	tenantLogs    observationregistry.Store
	activeWriter  *activeDatabaseWriterRegistration // Mounted admission shares its writer with the installation directory.
}

// RunNativeDatabaseOrderOwner joins the installed native owner, its protected
// kube-apiserver webhook and the bounded worker for the configured Environment.
// Before effects can run it acquires the webhook's address. Source fluctuations
// do not terminate the process or create a retry of a native physical write.
func RunNativeDatabaseOrderOwner(ctx context.Context, config NativeDatabaseOrderRuntime) error {
	return runNativeDatabaseOrderOwner(ctx, config, nil)
}

func runNativeDatabaseOrderOwner(ctx context.Context, config NativeDatabaseOrderRuntime,
	installed *dbordereffect.CNPGInstallationAdmission,
) error {
	if ctx == nil {
		return dborderowner.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if config.ProviderProbe != nil || (installed != nil && config.Provider != nil) {
		return dborderowner.ErrInvalid
	}
	if config.activeWriter != nil && (installed == nil || !config.Owner.Registry.EnvironmentScoped) {
		return dborderowner.ErrInvalid
	}
	if config.PollInterval <= 0 || config.DiscoveryTimeout <= 0 || config.ReconcileTimeout <= 0 {
		return errors.New("database order owner requires explicit positive polling and operation durations")
	}
	if err := config.loadOrderAdmission(); err != nil {
		return err
	}
	if err := config.loadWriterGuard(); err != nil {
		return err
	}
	server, err := databaseOrderAdmissionListener(&config, installed)
	if err != nil {
		return err
	}
	var listener net.Listener
	if server != nil {
		listener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", server.Addr)
		if err != nil {
			return errors.New("could not bind the database order admission listener")
		}
		defer listener.Close()
	}
	var owner *dborderbridge.NativeOwner
	var provider NativeDatabaseProviderRuntime
	var providerServer *http.Server
	var providerListener net.Listener
	var probe dborderowner.DatabaseProviderProbe
	if config.Provider != nil {
		provider = *config.Provider
		providerServer, err = databaseProviderProbeListener(provider)
		if err != nil {
			return err
		}
		providerListener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", providerServer.Addr)
		if err != nil {
			return errors.New("could not bind the database provider probe listener")
		}
		defer providerListener.Close()
		owner, probe, err = dborderbridge.OpenNativeOwnerWithProviderProbe(ctx, config.Owner, provider.Probe)
	} else if config.activeWriter != nil {
		owner, _, err = dborderbridge.OpenNativeOwnerWithProviderProbe(ctx, config.Owner, config.activeWriter.probe)
	} else {
		owner, err = dborderbridge.OpenNativeOwner(ctx, config.Owner)
	}
	if err != nil {
		return err
	}
	defer owner.Close()
	if providerServer != nil {
		if config.Owner.Registry.EnvironmentScoped {
			providerServer.Handler, err = nativeDatabaseWriterDirectory(owner, config.Owner, provider, probe)
			if err != nil {
				return err
			}
		} else {
			providerServer.Handler = databaseProviderProbeHandler(provider, config.Owner.Registry.Scope, probe)
		}
	}
	var workers []func(context.Context) error
	if server != nil {
		server.Handler = owner.Admission
		workers = append(workers, func(running context.Context) error {
			return apiserver.ServeBoundOwner(running, listener, server, "database order admission")
		})
	}
	if providerServer != nil {
		workers = append(workers, func(running context.Context) error {
			return apiserver.ServeBoundOwner(running, providerListener, providerServer, "database provider probe")
		})
	}
	var metricsOrders chan []dborderbridge.SourceOrder
	if config.tenantMetrics != nil || config.tenantLogs != nil {
		metricsOrders = make(chan []dborderbridge.SourceOrder, 1)
		workers = append(workers, func(running context.Context) error {
			runDatabaseTenantObservations(running, owner, config.tenantMetrics, config.tenantLogs, metricsOrders)
			return nil
		})
	}
	workers = append(workers, func(running context.Context) error {
		runDatabaseOrderPoll(running, owner.Coordinator, config, metricsOrders)
		return nil
	})
	if config.activeWriter == nil {
		return runDatabaseOrderOwnerWorkers(ctx, installed, owner.Admission, workers...)
	}
	if writer := config.activeWriter; writer.publication && (writer.sessions.activation != nil || writer.sessions.publicationReader != nil) {
		workers = append(workers, func(running context.Context) error {
			writer.sessions.reconcilePublicationDirectory(running, config.Owner.Registry.Scope)
			return nil
		})
	}
	return runDatabaseOrderOwnerWorkersWithWriter(ctx, installed, owner.Admission, func(running context.Context) (func(), error) {
		return config.activeWriter.register(running, owner, config.Owner)
	}, workers...)
}

func runDatabaseOrderOwnerWorkers(ctx context.Context, installed *dbordereffect.CNPGInstallationAdmission,
	admission http.Handler, workers ...func(context.Context) error,
) error {
	return runDatabaseOrderOwnerWorkersWithWriter(ctx, installed, admission, nil, workers...)
}

func runDatabaseOrderOwnerWorkersWithWriter(ctx context.Context, installed *dbordereffect.CNPGInstallationAdmission,
	admission http.Handler, register func(context.Context) (func(), error), workers ...func(context.Context) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if register != nil && installed == nil {
		return dborderowner.ErrInvalid
	}
	var release func()
	if installed != nil {
		var err error
		release, err = installed.Activate(admission)
		if err != nil {
			return err
		}
		// The caller closes the owner after this function returns. Release
		// joins any outstanding reviews before that close, including when an
		// independently failing worker has already started the release.
		defer release()
	}
	group, running := errgroup.WithContext(ctx)
	var withdraw func()
	if register != nil {
		var err error
		withdraw, err = register(running)
		if err != nil {
			_ = group.Wait()
			return err
		}
		defer withdraw()
	}
	if release != nil {
		stop := context.AfterFunc(running, func() {
			if withdraw != nil {
				withdraw()
			}
			release()
		})
		defer stop()
	}
	for _, worker := range workers {
		group.Go(func() error { return worker(running) })
	}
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

func databaseOrderAdmissionListener(config *NativeDatabaseOrderRuntime, installed *dbordereffect.CNPGInstallationAdmission) (*http.Server, error) {
	if installed != nil && config.Admission != (ControllerListener{}) {
		return nil, dborderowner.ErrInvalid
	}
	// OpenNativeOwner receives these same configurations and opens both the
	// sending client and the webhook in this process.
	cnpg := &config.Owner.CNPG
	if err := dbordereffect.BindCNPGServerOnlyAdmission(&cnpg.Writer, &cnpg.Admission); err != nil {
		return nil, err
	}
	if installed != nil {
		return nil, nil
	}
	return admissionListener(HTTPSListener{
		Address: config.Admission.Address, CertificateFile: config.Admission.CertificateFile, KeyFile: config.Admission.KeyFile,
	}, "database order admission", 5*time.Second)
}

type databaseOrderCoordinator interface {
	Discover(context.Context) ([]dborderbridge.SourceOrder, error)
	Reconcile(context.Context, string) (dborderbridge.Result, error)
}

func runDatabaseOrderPoll(ctx context.Context, owner databaseOrderCoordinator, config NativeDatabaseOrderRuntime,
	metricsOrders chan []dborderbridge.SourceOrder,
) {
	cnpg := config.Owner.CNPG
	for ctx.Err() == nil {
		read, cancel := context.WithTimeout(ctx, config.DiscoveryTimeout)
		validUntil, err := cnpg.Guard.Confirm(read, cnpg.Writer.Namespace, cnpg.Writer.Writer)
		confirmed := err == nil && read.Err() == nil && time.Now().Before(validUntil)
		cancel()
		var orders []dborderbridge.SourceOrder
		if confirmed {
			orders = pollDatabaseOrders(ctx, owner, config)
		} else if ctx.Err() == nil {
			slog.Warn("database order admission guard unavailable")
		}
		publishCNPGMetricsCandidates(metricsOrders, orders)
		timer := time.NewTimer(config.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func pollDatabaseOrders(ctx context.Context, owner databaseOrderCoordinator, config NativeDatabaseOrderRuntime) []dborderbridge.SourceOrder {
	read, cancel := context.WithTimeout(ctx, config.DiscoveryTimeout)
	orders, err := owner.Discover(read)
	cancel()
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, dborderowner.ErrDenied) {
			slog.Warn("database order discovery unavailable")
		}
		return nil
	}
	for _, order := range orders {
		if ctx.Err() != nil {
			return nil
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
	return orders
}
