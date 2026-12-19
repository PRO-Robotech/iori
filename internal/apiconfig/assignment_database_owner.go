// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// AssignmentDatabaseOrderRuntimeFactory supplies scoped effect authorities
// for a confirmed enrollment. It uses ctx only to prepare the configuration.
// The installation supplies Targets, PostgreSQL, WAL, CNPG writer credentials
// and the shared CNPG admission listener.
type AssignmentDatabaseOrderRuntimeFactory func(ctx context.Context, enrollment dborderbridge.ConfirmedScopeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error)

// The installation supplies this session after confirming the current scope
// enrollment. Its context is canceled on withdrawal or replacement. A new
// session can take over after the previous call has returned and drained.
type assignmentDatabaseOwnerSession struct {
	Enrollment dborderowner.ScopeEnrollment
	Binding    dborderbridge.InstallationScopeBinding
	ValidUntil time.Time
	Runtime    NativeDatabaseOrderRuntime
}

// runDatabaseOrderOwner serves one confirmed Environment for the lifetime of
// its assignment context and the shorter of the session and identity leases.
func (w *loadedAssignmentInstallationWorkload) runDatabaseOrderOwner(ctx context.Context, cfg assignmentControllerConfig,
	scope dborderowner.Scope, session assignmentDatabaseOwnerSession,
) error {
	if ctx == nil {
		return dborderowner.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	runtime, err := w.databaseOrderOwnerRuntime(cfg, scope, session)
	if err != nil {
		return err
	}
	ctx, cancelSession := context.WithDeadline(ctx, session.ValidUntil)
	defer cancelSession()
	owner := runtime.Owner
	registry := dborderbridge.InstallationRegistry{
		InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID, HomeAccountID: cfg.Iori.AccountID,
		ClusterID: owner.Registry.ClusterID, VaultAudience: w.embedded.local.preparation.material.VaultAudience,
		Workload: owner.InstallationWorkload, Targets: owner.Targets,
	}
	read, endRead := context.WithTimeout(ctx, runtime.DiscoveryTimeout)
	_, err = registry.ReadBoundTarget(read, session.Binding)
	if err == nil {
		err = read.Err()
	}
	endRead()
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	runtime.Owner.Targets = &assignmentDatabaseSessionTargets{registry: registry, binding: session.Binding, lifetime: ctx, stop: stop}
	return runNativeDatabaseOrderOwner(ctx, runtime, w.databaseAdmission)
}

// Native reconciliation and admission make their own target reads. Constrain
// each to the confirmed assignment even before discovery sees a newer listing.
type assignmentDatabaseSessionTargets struct {
	registry dborderbridge.InstallationRegistry
	binding  dborderbridge.InstallationScopeBinding
	lifetime context.Context
	stop     context.CancelFunc
}

func (t *assignmentDatabaseSessionTargets) BoundController() (string, string) {
	return t.registry.Targets.BoundController()
}

func (t *assignmentDatabaseSessionTargets) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	if environment != t.binding.Scope.Address.EnvironmentID || t.lifetime.Err() != nil {
		return nil, status.Error(codes.PermissionDenied, "database owner session cannot read this target")
	}
	target, err := t.registry.ReadBoundTarget(ctx, t.binding)
	if errors.Is(err, dborderowner.ErrDenied) {
		t.stop()
	}
	if t.lifetime.Err() != nil {
		return nil, status.Error(codes.PermissionDenied, "database owner session has ended")
	}
	return target, err
}

func (w *loadedAssignmentInstallationWorkload) databaseOrderOwnerRuntime(cfg assignmentControllerConfig,
	scope dborderowner.Scope, session assignmentDatabaseOwnerSession,
) (NativeDatabaseOrderRuntime, error) {
	var empty NativeDatabaseOrderRuntime
	if w == nil || w.config.DatabaseOrderRegistry == nil || w.config.NativeAdmission == nil || w.databaseAdmission == nil ||
		w.effectCredential == nil || w.embedded == nil || w.embedded.wal == nil || w.embedded.local == nil || w.embedded.local.preparation == nil {
		return empty, dborderowner.ErrUnavailable
	}
	if !validDatabaseMetadataScope(scope) || scope.InstallationID != cfg.InstallationID || scope.Address.AccountID == cfg.Iori.AccountID ||
		session.Enrollment.Scope != scope || session.Binding.Scope != scope {
		return empty, dborderowner.ErrDenied
	}
	runtime := session.Runtime
	owner := &runtime.Owner
	if runtime.Admission != (ControllerListener{}) || runtime.Provider != nil || owner.Database != nil || owner.WAL != nil || owner.CNPG.Writer.Credentials != nil {
		return empty, dborderowner.ErrInvalid
	}
	if !time.Now().Before(session.ValidUntil) || session.ValidUntil.After(session.Binding.ExpiresAt) || owner.Targets == nil {
		return empty, dborderowner.ErrUnavailable
	}
	profile := w.config.DatabaseOrderRegistry
	namespace := dbordereffect.NamespaceTarget{
		Scope: scope, ClusterID: w.config.ClusterID, Namespace: databaseInfrastructureNamespace, NamespaceUID: profile.InfraNamespaceUID,
	}
	workload, writer := owner.InstallationWorkload, owner.CNPG.Writer
	if !owner.Registry.EnvironmentScoped || owner.Registry.Scope != scope || owner.Registry.ClusterID != namespace.ClusterID ||
		owner.Registry.NamespaceUID != namespace.NamespaceUID || writer.Namespace != namespace ||
		writer.Writer.Username != w.tokenScope.writerUsername() || owner.ControllerID != cfg.Iori.ControllerID ||
		owner.ControllerHomeAccountID != cfg.Iori.AccountID || w.owner.Kind != "workloads" ||
		workload.TargetID != w.owner.TargetID || workload.TargetID != w.embedded.pin.Target.TargetID ||
		workload.ComponentID != w.owner.WorkloadComponentID || !slices.Equal(workload.RequiredPlatforms, profile.RequiredPlatforms) {
		return empty, dborderowner.ErrDenied
	}
	base, err := w.embedded.effect.Database.Load()
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	owner.Database, err = assignmentDatabaseWriterDatabase(base, session.Enrollment)
	if err != nil {
		return empty, err
	}
	owner.WAL = w.embedded.wal
	owner.CNPG.Writer.Credentials = func(ctx context.Context, asked dbordereffect.NamespaceTarget, actor dbordereffect.WriterIdentity) (string, error) {
		if asked != namespace || actor != writer.Writer || ctx == nil || ctx.Err() != nil {
			return "", dborderowner.ErrDenied
		}
		return w.effectCredential(ctx)
	}
	return runtime, nil
}

func assignmentDatabaseWriterDatabase(base *pgxpool.Config, pair dborderowner.ScopeEnrollment) (*pgxpool.Config, error) {
	writer, reader, err := dborderowner.ScopeProviderLoginNames(pair.Scope, pair.Generation)
	if err != nil || writer != pair.Writer.Name || reader != pair.Reader.Name ||
		pair.Writer.OID == 0 || pair.Reader.OID == 0 || pair.Writer.OID == pair.Reader.OID {
		return nil, dborderowner.ErrDenied
	}
	// Reuse the validation of the installation's projected controller
	// certificate. The new pool signs in directly as the enrolled writer.
	config, err := assignmentRegistrarDatabase(base)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	config.ConnConfig.User = writer
	previous := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if previous != nil {
			if err := previous(ctx, conn); err != nil {
				return err
			}
		}
		// PostgreSQL verifies the scoped session name on every connection.
		// Check its catalog OID too, in case a login was dropped and recreated.
		const query = `SELECT session_user = $1::name AND current_user = session_user
			AND NOT pg_catalog.pg_is_in_recovery()
			AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = session_user AND oid = $2::oid AND rolcanlogin)
			AND EXISTS (SELECT FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid() AND ssl AND client_dn IS NOT NULL)`
		var allowed bool
		if err := conn.QueryRow(ctx, query, writer, pair.Writer.OID).Scan(&allowed); err != nil || !allowed {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return config, nil
}
