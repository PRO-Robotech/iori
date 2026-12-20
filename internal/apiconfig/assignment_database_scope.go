// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

type assignmentDatabaseOrderRegistry struct {
	InfraNamespaceUID string   `json:"infraNamespaceUid"`
	RequiredPlatforms []string `json:"requiredPlatforms"`
}

func (w *loadedAssignmentInstallationWorkload) databaseOrderRegistry(cfg assignmentControllerConfig, transport controllerclient.Config,
	targets workloadfederation.ActiveTargetReader,
) (*dborderbridge.InstallationRegistry, error) {
	profile := w.config.DatabaseOrderRegistry
	if profile == nil {
		return nil, nil
	}
	reader, ok := targets.(dborderbridge.TargetReader)
	if !ok || reader == nil || w.embedded == nil || w.embedded.wal == nil ||
		w.embedded.local == nil || w.embedded.local.preparation == nil ||
		w.config.NativeAdmission == nil || !slices.Equal(profile.RequiredPlatforms, []string{"linux/amd64"}) ||
		w.owner.Kind != "workloads" || w.owner.TargetID != w.embedded.pin.Target.TargetID ||
		transport.ControllerID != cfg.Iori.ControllerID || transport.AccountID != cfg.Iori.AccountID {
		return nil, errors.New("database registry requires the installed native controller and ordinary workload profile")
	}
	controller, home := reader.BoundController()
	preparation := w.embedded.local.preparation
	if controller == "" || controller != transport.ControllerID || home == "" || home != transport.AccountID ||
		preparation.clusterID == "" || preparation.clusterID != w.config.ClusterID || preparation.material.VaultAudience == "" {
		return nil, errors.New("database registry controller or federation binding mismatch")
	}
	return &dborderbridge.InstallationRegistry{
		InstallationID: cfg.InstallationID, ControllerID: controller, HomeAccountID: home, ClusterID: w.config.ClusterID,
		VaultAudience: preparation.material.VaultAudience, Targets: reader, Workload: dborderbridge.InstallationWorkloadTarget{
			TargetID: w.owner.TargetID, ComponentID: w.owner.WorkloadComponentID, RequiredPlatforms: slices.Clone(profile.RequiredPlatforms),
		},
	}, nil
}

func (w *loadedAssignmentInstallationWorkload) databaseOrderRegistrar() (*pgxpool.Config, error) {
	// The same component certificate is mapped to a separate, non-inheriting
	// registrar login. Load the projected key pair afresh for each operation.
	database, err := w.embedded.effect.Database.Load()
	if err != nil {
		return nil, err
	}
	return assignmentRegistrarDatabase(database)
}

func (w *loadedAssignmentInstallationWorkload) reconcileDatabaseOrderScope(ctx context.Context, registry *dborderbridge.InstallationRegistry,
	address fenceproof.Address,
) (dborderbridge.ConfirmedScopeEnrollment, error) {
	database, err := w.databaseOrderRegistrar()
	if err != nil {
		return dborderbridge.ConfirmedScopeEnrollment{}, err
	}
	return registry.ReconcileEnrollment(ctx, store.Address(address), database, w.embedded.wal)
}

func (w *loadedAssignmentInstallationWorkload) openDatabaseOrderScope(cfg assignmentControllerConfig, registry *dborderbridge.InstallationRegistry,
	reconcile func(context.Context, fenceproof.Address) (dborderbridge.ConfirmedScopeEnrollment, error),
) func(context.Context, fenceproof.Address, int64, int64) (assignmentcontroller.InstallationDatabaseSession, error) {
	return func(ctx context.Context, address fenceproof.Address, generation, revision int64) (assignmentcontroller.InstallationDatabaseSession, error) {
		var empty assignmentcontroller.InstallationDatabaseSession
		confirmed, err := reconcile(ctx, address)
		if err != nil {
			return empty, err
		}
		binding := confirmed.Binding
		scope := dborderowner.Scope{InstallationID: registry.InstallationID, Address: store.Address(address)}
		if binding.Generation != generation || binding.Revision != revision {
			return empty, dborderowner.ErrDenied
		}
		if err := validateAssignmentDatabaseEnrollment(confirmed, scope, *registry); err != nil {
			return empty, err
		}
		preparation := w.embedded.local.preparation
		vault, err := preparation.assignmentDatabaseVault(scope)
		if err != nil {
			return empty, err
		}
		leaseLimit := time.Now().Add(assignmentDatabaseOwnerLease)
		if binding.ExpiresAt.Before(leaseLimit) {
			leaseLimit = binding.ExpiresAt
		}
		preparing, cancel := context.WithDeadline(ctx, leaseLimit)
		defer cancel()
		input := AssignmentDatabaseOrderRuntimeEnrollment{ConfirmedScopeEnrollment: confirmed}
		var directory *databaseEnrollmentDirectory
		var report assignmentDatabaseRuntimeReport
		if profile := cfg.DatabaseOrderDirectory; profile != nil && profile.PublicationPeer != nil {
			if !profile.PublicationPeer.allowsWriter(scope, registry.InstallationID) {
				return empty, dborderowner.ErrDenied
			}
			directory = w.databaseEnrollments
			report, err = directory.readForWriter(preparing, confirmed)
			if err != nil {
				return empty, err
			}
			readback := report.readback.clone()
			receipt := readback.Receipt
			if receipt.Namespace != vault.Namespace || receipt.BindingMount != vault.KVMount || receipt.PrimaryMount != preparation.material.Vault.KVMount {
				return empty, dborderowner.ErrDenied
			}
			input.OpenBao = &readback
		}
		runtime, expires, err := w.databaseOrderRuntime(preparing, input)
		if err != nil {
			return empty, err
		}
		// The installed factory owns these freshly loaded per-session keys.
		// Validation can fail before Run takes ownership of them.
		var cleanup func()
		if w.databaseNative != nil {
			cleanup = sync.OnceFunc(func() { clearDatabaseSessionMaterial(&runtime.Owner) })
		}
		transferred := false
		defer func() {
			if !transferred && cleanup != nil {
				cleanup()
			}
		}()
		if directory != nil {
			if err := report.bind(&runtime); err != nil {
				return empty, err
			}
		}
		bound, err := w.bindAssignmentDatabaseAuthorities(preparing, *registry, binding, runtime)
		if err != nil {
			return empty, err
		}
		runtime = bound
		if directory != nil {
			if err := report.bindProbe(directory, confirmed, &runtime); err != nil {
				return empty, err
			}
		}
		if leaseLimit.Before(expires) {
			expires = leaseLimit
		}
		if preparing.Err() != nil || !time.Now().Before(expires) {
			return empty, dborderowner.ErrUnavailable
		}
		transferred = true
		return assignmentcontroller.InstallationDatabaseSession{ValidUntil: expires, Release: cleanup, Run: func(lifetime context.Context) error {
			session := assignmentDatabaseOwnerSession{ConfirmedScopeEnrollment: confirmed, ValidUntil: expires, Runtime: runtime}
			running, stop := context.WithDeadline(lifetime, expires)
			defer stop()
			confirm := func(ctx context.Context) error {
				read, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
				defer cancel()
				if err := read.Err(); err != nil {
					return err
				}
				if directory != nil {
					return report.confirm(read, directory, confirmed)
				}
				database, err := w.databaseOrderRegistrar()
				if err != nil {
					return err
				}
				if err := registry.ConfirmEnrollment(read, confirmed, database, w.embedded.wal); err != nil {
					return err
				}
				return read.Err()
			}
			// The factory may have waited for remote authorities. Reconfirm the
			// assignment and its SQL/WAL enrollment before occupying admission.
			if err := confirm(running); err != nil {
				return err
			}
			group, running := errgroup.WithContext(running)
			group.Go(func() error {
				defer stop()
				return w.runDatabaseOrderOwner(running, cfg, scope, session)
			})
			group.Go(func() error {
				return confirmAssignmentDatabaseSession(running, cfg.PollInterval.Value(), confirm)
			})
			return group.Wait()
		}}, nil
	}
}

func confirmAssignmentDatabaseSession(ctx context.Context, interval time.Duration, confirm func(context.Context) error) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := confirm(ctx); err != nil {
				return err
			}
		}
	}
}

func assignmentRegistrarDatabase(config *pgxpool.Config) (*pgxpool.Config, error) {
	return databaseOrderComponentLogin(config, databaseOrderRegistrar)
}

type databaseOrderLogin uint8

const (
	databaseOrderRegistrar databaseOrderLogin = iota + 1
	databaseOrderDirectory
)

// Only installed component credentials can select an initial registry role.
// No DSN, role name or client certificate comes from the workload request.
func databaseOrderComponentLogin(config *pgxpool.Config, role databaseOrderLogin) (*pgxpool.Config, error) {
	invalid := errors.New("database registry requires the component's certificate-only primary connection")
	var source, cn, destination string
	switch role {
	case databaseOrderRegistrar:
		source, cn, destination = "iori_workload_fence", "iori_controller", "iori_db_order_scope_registrar"
	case databaseOrderDirectory:
		source, cn, destination = "iori_vault_workload_guard", "iori_proxy", "iori_db_order_scope_directory"
	default:
		return nil, invalid
	}
	if config == nil || config.ConnConfig == nil {
		return nil, invalid
	}
	conn := config.ConnConfig
	tls := conn.TLSConfig
	if conn.Database != "iori" || conn.User != source || conn.Password != "" ||
		conn.Host == "" || len(conn.Fallbacks) != 0 || tls == nil || tls.RootCAs == nil || tls.InsecureSkipVerify ||
		tls.ServerName != conn.Host || len(tls.Certificates) != 1 || len(tls.Certificates[0].Certificate) == 0 ||
		tls.Certificates[0].PrivateKey == nil {
		return nil, invalid
	}
	leaf, err := x509.ParseCertificate(tls.Certificates[0].Certificate[0])
	if err != nil || leaf.Subject.CommonName != cn || leaf.IsCA {
		return nil, invalid
	}
	db := config.Copy()
	db.ConnConfig.User = destination
	db.MinConns, db.MinIdleConns, db.MaxConns = 0, 0, 1
	return db, nil
}
