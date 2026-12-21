// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	databaseControllerMount          = "/var/run/iori/kubernetes/"
	databaseOpenBaoOrigin            = "https://openbao.prt-openbao.svc.cluster.local:8200"
	databaseOfferDirectoryLogin      = "iori_db_order_scope_directory"
	databaseOfferDirectoryCommonName = "iori_database_qualification_directory"
)

var (
	errDatabaseInstallationRegistry = errors.New("database order registrar or WAL confirmation unavailable")
	errDatabaseInstallationBao      = errors.New("OpenBao database enrollment policies or Kubernetes Auth unavailable")
	errDatabaseInstallationRunning  = errors.New("database installation reconciliation is already running")
)

type databaseInstallationChecks struct {
	registry         func(context.Context) error
	directory        func(context.Context) error
	bao              func(context.Context) (time.Time, error)
	offerProjection  kindidentity.DatabaseOfferReadConfig
	reconcileOffer   func(context.Context)
	reconcileIngress func(context.Context)
	running          atomic.Bool
}

// Always load the projected controller client certificate from disk. The
// registrar has no tenant writer privileges and reads catalog metadata only.
func checkDatabaseRegistrar(ctx context.Context, db Database, wal store.WALAuthority, installation string) error {
	database, err := db.Load()
	if err != nil {
		return store.WrapPostgresStartupError(dborderowner.ErrUnavailable, "controller database material", err)
	}
	registry, err := assignmentRegistrarDatabase(database)
	if err != nil {
		return store.WrapPostgresStartupError(dborderowner.ErrUnavailable, "controller certificate and registrar login", err)
	}
	return dborderowner.ConfirmScopeProviderReadiness(ctx, registry, wal, installation)
}

// Read the projected qualification-directory credential afresh for each offer.
func loadDatabaseOfferDirectory(db Database) (*pgxpool.Config, error) {
	directory, err := db.Load()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	leaf := qualificationConnectionLeaf(directory, databaseOfferDirectoryLogin)
	if leaf == nil || leaf.Subject.CommonName != databaseOfferDirectoryCommonName {
		return nil, dborderowner.ErrUnavailable
	}
	directory.MinConns, directory.MinIdleConns, directory.MaxConns = 0, 0, 1
	return directory, nil
}

func (c *databaseInstallationChecks) checkOfferRegistry(ctx context.Context) error {
	// An external writer can still serve its profiles, but only the installed
	// native directory credential can support an installation offer.
	if c.directory == nil {
		return dborderowner.ErrUnavailable
	}
	if err := c.registry(ctx); err != nil {
		return err
	}
	return c.directory(ctx)
}

func databaseOfferProjection(scope installationKubernetesTokenScope, kube controllerTokenRequest, origin string) (kindidentity.DatabaseOfferReadConfig, error) {
	const issuer = "https://kubernetes.default.svc.cluster.local"
	if scope.namespace != "prt-iori" || scope.serviceAccount != "iori-controller" ||
		scope.podName == "" || scope.podUID == "" || scope.issuer != issuer || scope.audience != issuer ||
		kube.ServiceAccount != scope.serviceAccount || kube.Issuer != issuer ||
		kube.TokenFile != databaseControllerMount+"token" || origin != databaseOpenBaoOrigin {
		return kindidentity.DatabaseOfferReadConfig{}, errors.New("database order registry requires the installed controller Pod and OpenBao projection")
	}
	return kindidentity.DatabaseOfferReadConfig{
		OpenBaoOrigin: origin, OpenBaoCAFile: databaseControllerMount + "openbao-root.crt",
		KubernetesTokenFile: kube.TokenFile, OfferTokenFile: databaseControllerMount + "database-offer-token",
		PodName: scope.podName, PodUID: scope.podUID,
	}, nil
}

// Called after the ordinary workload factory has verified the registry's
// controller, local plan, WAL authority and federated workload identity.
func (w *loadedAssignmentInstallationWorkload) databaseInstallation(cfg assignmentControllerConfig) (*databaseInstallationChecks, error) {
	if w.config.DatabaseOrderRegistry == nil {
		return nil, nil
	}
	material := w.embedded.local.preparation.material
	projection, err := databaseOfferProjection(w.tokenScope, cfg.Iori.FederatedCredential.Kubernetes, material.Vault.Origin)
	if err != nil {
		return nil, err
	}
	checks := &databaseInstallationChecks{
		registry: func(ctx context.Context) error {
			return checkDatabaseRegistrar(ctx, w.embedded.effect.Database, w.embedded.wal, cfg.InstallationID)
		},
		bao: func(ctx context.Context) (time.Time, error) {
			return kindidentity.CheckBaoDatabaseOffer(ctx, projection)
		},
		offerProjection: projection,
	}
	if runtime := cfg.DatabaseOrderRuntime; runtime != nil {
		db := runtime.Close.SQL.Directory
		var extra []func(context.Context, store.QueryRower) error
		if profile := cfg.DatabaseOrderDirectory; profile != nil && profile.MigrationProof != nil {
			extra = append(extra, store.ConfirmMigrationAPIGrants)
		}
		checks.directory = func(ctx context.Context) error {
			directory, err := loadDatabaseOfferDirectory(db)
			if err != nil {
				return err
			}
			return dborderowner.ConfirmScopeDirectoryReadiness(ctx, directory, w.embedded.wal, extra...)
		}
	}
	return checks, nil
}

func (c *databaseInstallationChecks) confirm(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	group, checkCtx := errgroup.WithContext(ctx)
	var until time.Time
	group.Go(func() error {
		if err := c.registry(checkCtx); err != nil {
			// Only checkDatabaseRegistrar supplies sanitized phase names.
			if errors.Is(err, dborderowner.ErrUnavailable) {
				return err
			}
			return errDatabaseInstallationRegistry
		}
		return nil
	})
	group.Go(func() error {
		var err error
		until, err = c.bao(checkCtx)
		if err != nil || !time.Now().Before(until) {
			return errDatabaseInstallationBao
		}
		return nil
	})
	if err := group.Wait(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !time.Now().Before(until) {
		return errDatabaseInstallationBao
	}
	return nil
}

// The startup checks hold back Pod readiness while reconciliation continues.
// The database offer also needs a current CNPG lease, which can only become
// available after installation. Its observation runs for the controller's lifetime.
func (c *databaseInstallationChecks) gate(run AssignmentControllerPoll, interval time.Duration) AssignmentControllerPoll {
	if c == nil {
		return run
	}
	return func(ctx context.Context, emit func(assignmentcontroller.Event), observe func(error)) error {
		// Reserve the entire run before starting background checks. The native
		// scheduler reserves its own run inside the callback below.
		if !c.running.CompareAndSwap(false, true) {
			return errDatabaseInstallationRunning
		}
		defer c.running.Store(false)
		if observe == nil && c.reconcileOffer == nil && c.reconcileIngress == nil {
			return run(ctx, emit, nil)
		}
		checkCtx, cancel := context.WithCancel(ctx)
		// Revocation is independent of installation readiness. In particular,
		// a missing database or proxy must not leave a previously open rule.
		var ingress sync.WaitGroup
		if c.reconcileIngress != nil {
			ingress.Go(func() { c.reconcileIngress(checkCtx) })
		}
		done := make(chan struct{})
		// Discovery and the initial SQL/OpenBao checks are independent. If
		// discovery wins, publish success while that observation is still
		// fresh instead of waiting for the next full validation cycle.
		var mu sync.Mutex
		var ready bool
		var discovered time.Time
		publish := func(err error) {
			mu.Lock()
			defer mu.Unlock()
			discovered = time.Time{}
			if err == nil && !ready {
				discovered = time.Now()
				err = errDatabaseInstallationPending
			}
			observe(err)
		}
		awaitInstallation := func() bool {
			var last string
			for checkCtx.Err() == nil {
				err := c.confirm(checkCtx)
				if err == nil {
					mu.Lock()
					ready = true
					if !discovered.IsZero() && time.Since(discovered) < interval && checkCtx.Err() == nil {
						observe(nil)
					}
					mu.Unlock()
					slog.InfoContext(checkCtx, "database order registrar, WAL and OpenBao enrollment confirmed")
					return true
				}
				if err.Error() != last && checkCtx.Err() == nil {
					slog.WarnContext(checkCtx, "waiting for database order installation", "error", err)
					last = err.Error()
				}
				select {
				case <-checkCtx.Done():
					return false
				case <-time.After(interval):
				}
			}
			return false
		}
		go func() {
			defer close(done)
			if (observe == nil || awaitInstallation()) && c.reconcileOffer != nil && checkCtx.Err() == nil {
				c.reconcileOffer(checkCtx)
			}
		}()
		defer func() {
			cancel()
			<-done
			ingress.Wait()
		}()
		if observe == nil {
			publish = nil
		}
		return run(ctx, emit, publish)
	}
}

var errDatabaseInstallationPending = errors.New("waiting for database order installation checks")
