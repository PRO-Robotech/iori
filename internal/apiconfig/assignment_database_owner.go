// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// AssignmentDatabaseOrderRuntimeFactory supplies scoped effect authorities
// for a confirmed enrollment. It uses ctx only to prepare the configuration.
// The installation supplies Targets, PostgreSQL, WAL, the namespace reader,
// CNPG writer credentials and the shared CNPG admission listener. The
// installed workload delivery profile must pin the database binding store.
type AssignmentDatabaseOrderRuntimeFactory func(ctx context.Context, enrollment AssignmentDatabaseOrderRuntimeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error)

// AssignmentDatabaseOrderRuntimeEnrollment carries the installation's
// confirmed scope and the public OpenBao pins available to its factory.
type AssignmentDatabaseOrderRuntimeEnrollment struct {
	dborderbridge.ConfirmedScopeEnrollment
	// OpenBao contains the independently observed public registration when
	// the installation uses the OpenBao publication directory.
	OpenBao *DatabaseEnrollmentReportReadback
}

// The installation supplies this session after confirming the current scope
// enrollment. Its context is canceled on withdrawal or replacement. A new
// session can take over after the previous call has returned and drained.
type assignmentDatabaseOwnerSession struct {
	dborderbridge.ConfirmedScopeEnrollment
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
	ctx, stop := context.WithDeadline(ctx, session.ValidUntil)
	defer stop()
	runtime, err := w.databaseOrderOwnerRuntime(ctx, cfg, scope, session)
	if err != nil {
		return err
	}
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
	runtime.tenantMetrics = w.databaseMetrics
	runtime.Owner.Targets = &assignmentDatabaseSessionTargets{registry: registry, binding: session.Binding, lifetime: ctx, stop: stop}
	return runNativeDatabaseOrderOwner(ctx, runtime, w.databaseAdmission)
}

// The periodic assignment read can lag behind a failover. Check the actual
// authority on each writer transaction so a new primary or WAL generation
// must first obtain a fresh enrollment. The pin never replaces confirmation.
type assignmentDatabaseSessionWAL struct {
	live     store.WALAuthority
	enrolled store.WALApproval
}

func (a assignmentDatabaseSessionWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary != a.enrolled.Primary || a.enrolled.Generation == 0 || a.enrolled.Standby == "" {
		return store.WALApproval{}, dborderowner.ErrUnavailable
	}
	current, err := a.live.Open(ctx, primary)
	if err != nil {
		return store.WALApproval{}, err
	}
	if current != a.enrolled {
		return store.WALApproval{}, dborderowner.ErrUnavailable
	}
	return current, nil
}

func (a assignmentDatabaseSessionWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if approval != a.enrolled || approval.Generation == 0 || approval.Standby == "" || boundary.Primary != approval.Primary {
		return dborderowner.ErrUnavailable
	}
	return a.live.Confirm(ctx, approval, boundary)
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
	if ctx == nil || environment != t.binding.Scope.Address.EnvironmentID || t.lifetime.Err() != nil {
		return nil, status.Error(codes.PermissionDenied, "database owner session cannot read this target")
	}
	read, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(t.lifetime, cancel)
	defer stop()
	defer cancel()
	target, err := t.registry.ReadBoundTarget(read, t.binding)
	if errors.Is(err, dborderowner.ErrDenied) {
		t.stop()
	}
	if t.lifetime.Err() != nil {
		return nil, status.Error(codes.PermissionDenied, "database owner session has ended")
	}
	return target, err
}

func (w *loadedAssignmentInstallationWorkload) databaseOrderOwnerRuntime(ctx context.Context, cfg assignmentControllerConfig,
	scope dborderowner.Scope, session assignmentDatabaseOwnerSession,
) (NativeDatabaseOrderRuntime, error) {
	var empty NativeDatabaseOrderRuntime
	if w == nil || w.config.DatabaseOrderRegistry == nil || w.config.NativeAdmission == nil || w.databaseAdmission == nil ||
		w.effectCredential == nil || w.embedded == nil || w.embedded.wal == nil || w.embedded.local == nil || w.embedded.local.preparation == nil {
		return empty, dborderowner.ErrUnavailable
	}
	profile, preparation := w.config.DatabaseOrderRegistry, w.embedded.local.preparation
	installation := dborderbridge.InstallationRegistry{
		InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID, HomeAccountID: cfg.Iori.AccountID,
		ClusterID: w.config.ClusterID, VaultAudience: preparation.material.VaultAudience,
		Workload: dborderbridge.InstallationWorkloadTarget{
			TargetID: w.owner.TargetID, ComponentID: w.owner.WorkloadComponentID, RequiredPlatforms: slices.Clone(profile.RequiredPlatforms),
		},
	}
	if err := validateAssignmentDatabaseEnrollment(session.ConfirmedScopeEnrollment, scope, installation); err != nil {
		return empty, err
	}
	runtime := session.Runtime
	owner := &runtime.Owner
	if runtime.Admission != (ControllerListener{}) || runtime.Provider != nil || owner.Database != nil || owner.WAL != nil ||
		owner.CNPG.Writer.Credentials != nil || owner.CNPG.Writer.VerifyNamespace != nil || owner.CNPG.Writer.RootCAs != nil {
		return empty, dborderowner.ErrInvalid
	}
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(session.ValidUntil) ||
		session.ValidUntil.After(session.Binding.ExpiresAt) || owner.Targets == nil {
		return empty, dborderowner.ErrUnavailable
	}
	namespace := dbordereffect.NamespaceTarget{
		Scope: scope, ClusterID: w.config.ClusterID, Namespace: databaseInfrastructureNamespace, NamespaceUID: profile.InfraNamespaceUID,
	}
	workload, writer := owner.InstallationWorkload, owner.CNPG.Writer
	controller, home := owner.Targets.BoundController()
	kube := w.embedded.effect.Kubernetes
	if !owner.Registry.EnvironmentScoped || owner.Registry.Scope != scope || owner.Registry.ClusterID != namespace.ClusterID ||
		owner.Registry.NamespaceUID != namespace.NamespaceUID || writer.Namespace != namespace ||
		writer.Origin != kube.Origin || writer.CAFile != kube.CAFile ||
		controller != cfg.Iori.ControllerID || home != cfg.Iori.AccountID || owner.ControllerID != cfg.Iori.ControllerID ||
		owner.ControllerHomeAccountID != cfg.Iori.AccountID || w.owner.Kind != "workloads" ||
		workload.TargetID != w.owner.TargetID || workload.TargetID != w.embedded.pin.Target.TargetID ||
		workload.ComponentID != w.owner.WorkloadComponentID || !slices.Equal(workload.RequiredPlatforms, profile.RequiredPlatforms) {
		return empty, dborderowner.ErrDenied
	}
	vault, err := preparation.assignmentDatabaseVault(scope)
	if err != nil {
		return empty, err
	}
	path := owner.Registry.VaultPathPrefix
	prefix, underMount := strings.CutPrefix(path, vault.KVMount+"/data/")
	ref := workloaddelivery.Reference{Path: path, Version: "1"}
	if owner.Registry.Vault != vault || !underMount || prefix == "" || !ref.Valid() {
		return empty, dborderowner.ErrDenied
	}
	actor, _, err := w.assignmentDatabaseWriterActor(ctx)
	if err != nil {
		return empty, err
	}
	if actor.CredentialID == "" || writer.Writer != (dbordereffect.WriterIdentity{Username: actor.Username, UID: actor.UID}) {
		return empty, dborderowner.ErrDenied
	}
	if err := runtime.loadOrderAdmission(); err != nil {
		return empty, errors.Join(dborderowner.ErrInvalid, err)
	}
	runtime.OrderAdmission = nil
	owner.Admission = assignmentDatabaseOrderAdmission{binding: session.Binding, lifetime: ctx, expires: session.ValidUntil, authority: owner.Admission}
	identity, err := kubeobserve.NewProfileIdentityReader(w.identity)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	base, err := w.embedded.effect.Database.Load()
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	owner.Database, err = assignmentDatabaseWriterDatabase(base, session.Enrollment)
	if err != nil {
		return empty, err
	}
	owner.WAL = assignmentDatabaseSessionWAL{live: w.embedded.wal, enrolled: session.Approval}
	owner.InstallationWorkload = installation.Workload
	owner.CNPG.Writer.RootCAs, err = LoadRoots(writer.CAFile)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	owner.CNPG.Writer.VerifyNamespace = func(read context.Context, asked dbordereffect.NamespaceTarget) error {
		if asked != namespace || read == nil || read.Err() != nil || ctx.Err() != nil {
			return dborderowner.ErrDenied
		}
		bounded, cancel := context.WithDeadline(read, session.ValidUntil)
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		defer cancel()
		if err := identity.CheckNamespace(bounded, namespace.ClusterID, namespace.Namespace, kubeobserve.UID(namespace.NamespaceUID)); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return bounded.Err()
	}
	owner.CNPG.Writer.Credentials = func(read context.Context, asked dbordereffect.NamespaceTarget, expected dbordereffect.WriterIdentity) (string, error) {
		if asked != namespace || expected != writer.Writer || read == nil || read.Err() != nil || ctx.Err() != nil {
			return "", dborderowner.ErrDenied
		}
		current, token, err := w.assignmentDatabaseWriterActor(read)
		if err != nil || ctx.Err() != nil || current.UID != expected.UID || current.CredentialID == "" {
			return "", dborderowner.ErrUnavailable
		}
		return token, nil
	}
	if err := w.bindDatabaseDirectoryWriter(cfg, &runtime); err != nil {
		return empty, err
	}
	if runtime.activeWriter != nil {
		runtime.activeWriter.enrollment = session.Enrollment
	}
	if w.databaseOrderAudit != nil {
		if managed := w.managedHTTPS(); managed != nil && managed.registry != nil &&
			w.databaseOrderAudit.itemReader != (assignmentDatabaseOrderItemReader{}) {
			runtime.tenantLogs = managed.registry
		}
		if err := w.databaseOrderAudit.bind(ctx, &runtime); err != nil {
			return empty, err
		}
	}
	if w.databaseNative != nil {
		if err := bindCNPGServerCertificate(w.databaseNative.cnpg, &owner.CNPG); err != nil {
			return empty, err
		}
		// The guard is materialized by the native audit reader. Compare its
		// independently projected lease key before the writer can run.
		if owner.CNPG.Guard == nil {
			return empty, dborderowner.ErrUnavailable
		}
		for _, verification := range owner.Proof.Keys {
			if owner.CNPG.Guard.UsesLeaseKey(verification.PublicKey) {
				return empty, dborderowner.ErrDenied
			}
		}
		if err := w.databaseNative.material.bind(owner, w.databaseNative.cnpg, session.ValidUntil); err != nil {
			return empty, err
		}
	}
	if w.databaseOpenBaoAudit != nil {
		if err := w.databaseOpenBaoAudit.bind(ctx, owner); err != nil {
			return empty, err
		}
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
	return pinAssignmentDatabaseScopeLogin(config, pair.Writer), nil
}

func pinAssignmentDatabaseScopeLogin(config *pgxpool.Config, login dborderowner.ScopeLogin) *pgxpool.Config {
	config.ConnConfig.User = login.Name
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
		if err := conn.QueryRow(ctx, query, login.Name, login.OID).Scan(&allowed); err != nil || !allowed {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return config
}
