// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// NativeMigrationDatabaseObservation is confined to the migration authority.
// No SQL login, connection endpoint or OpenBao path crosses this boundary.
type NativeMigrationDatabaseObservation struct {
	Database            dbordereffect.CNPGMigrationDatabase
	ServerLeafDERSHA256 string
	ObservedAt          time.Time
	FreshUntil          time.Time
	ValidUntil          time.Time
}

type ReadNativeMigrationDatabase func(ctx context.Context, subject string, basis dborderstatus.Basis,
	registeredVersion string) (NativeMigrationDatabaseObservation, error)

type ReadNativeMigrationDatabaseOrder func(ctx context.Context, subject string, order dborderowner.EffectOrder,
	registeredVersion string) (NativeMigrationDatabaseObservation, error)

// MigrationDatabaseReader binds a migration lookup to the same scoped owner,
// live SQL verifier and WAL registry as DatabaseOrderStatusReader. Registration
// and the human IAM grant must be independently current on both sides of SQL.
func (o *NativeOwner) MigrationDatabaseReader(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig,
	vaultAudience string, registered dborderowner.CheckDatabaseRegistration, check dborderowner.DatabaseSubjectCheck,
) (ReadNativeMigrationDatabase, error) {
	reader, err := o.nativeMigrationReader(config, probe, vaultAudience, registered, check)
	if err != nil {
		return nil, err
	}
	return reader.read, nil
}

// MigrationDatabaseOrderReader derives the current status basis from the
// installed target. A remote request supplies only the exact accepted order.
func (o *NativeOwner) MigrationDatabaseOrderReader(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig,
	vaultAudience string, registered dborderowner.CheckDatabaseRegistration, check dborderowner.DatabaseSubjectCheck,
) (ReadNativeMigrationDatabaseOrder, error) {
	reader, err := o.nativeMigrationReader(config, probe, vaultAudience, registered, check)
	if err != nil {
		return nil, err
	}
	return reader.readEffectOrder, nil
}

func (o *NativeOwner) nativeMigrationReader(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig,
	vaultAudience string, registered dborderowner.CheckDatabaseRegistration, check dborderowner.DatabaseSubjectCheck,
) (nativeMigrationReader, error) {
	var empty nativeMigrationReader
	reader, err := o.nativeOrderReader(config, probe, vaultAudience)
	if err != nil {
		return empty, err
	}
	ns := config.CNPG.Writer.Namespace
	if registered == nil || check == nil || reader.readBinding == nil || ns != config.OpenBao.Material.Namespace ||
		ns.Scope != config.Registry.Scope || ns.ClusterID != reader.authority.profile.ClusterID ||
		ns.NamespaceUID != reader.authority.profile.ProviderNamespaceUID {
		return empty, dborderowner.ErrInvalid
	}
	return nativeMigrationReader{observe: reader.observe, readAssignment: reader.authority.readAssignment, namespace: ns,
		registered: registered, check: check}, nil
}

type nativeMigrationReader struct {
	observe        func(context.Context, dborderstatus.Basis) (nativeOrderObservation, error)
	readAssignment func(context.Context, dborderowner.Key) (nativePublicationAssignment, time.Time, error)
	namespace      dbordereffect.NamespaceTarget
	registered     dborderowner.CheckDatabaseRegistration
	check          dborderowner.DatabaseSubjectCheck
}

func (r nativeMigrationReader) readEffectOrder(ctx context.Context, subject string, order dborderowner.EffectOrder,
	version string,
) (NativeMigrationDatabaseObservation, error) {
	var empty NativeMigrationDatabaseObservation
	if ctx == nil || ctx.Err() != nil || r.readAssignment == nil {
		return empty, dborderowner.ErrUnavailable
	}
	scope := r.namespace.Scope
	if order.Key.Scope != scope || !databaseidentity.ValidRequestID(order.Key.RequestID) {
		return empty, dborderowner.ErrDenied
	}
	assignment, until, err := r.readAssignment(ctx, order.Key)
	if errors.Is(err, dborderowner.ErrNotFound) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil {
		return empty, safeError(err)
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	source, a := assignment.source, scope.Address
	basis := dborderstatus.Basis{InstallationID: scope.InstallationID, Address: a, RequestID: order.Key.RequestID,
		SourceID:            databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, order.Key.RequestID),
		ControllerSubjectID: source.ControllerSubjectID, Class: source.Class, Revision: source.SpecRevision, SpecDigest: source.SpecDigest,
		AssignmentGeneration: source.AssignmentGeneration, ProtectedTargetsDigest: source.ProtectedTargetsDigest}
	fact, err := r.read(ctx, subject, basis, version)
	if err != nil {
		return empty, err
	}
	if fact.Database.Order != order {
		return empty, dborderowner.ErrDenied
	}
	return fact, nil
}

func (r nativeMigrationReader) read(ctx context.Context, subject string, basis dborderstatus.Basis, version string) (NativeMigrationDatabaseObservation, error) {
	var empty NativeMigrationDatabaseObservation
	if ctx == nil || ctx.Err() != nil || r.observe == nil || r.check == nil || r.registered == nil {
		return empty, dborderowner.ErrUnavailable
	}
	stamp, ok := databaseidentity.RegistrationTime(version)
	scope := r.namespace.Scope
	a := scope.Address
	if !ok || stamp.After(time.Now()) || basis.InstallationID != scope.InstallationID || basis.Address != a ||
		!databaseidentity.ValidRequestID(basis.RequestID) || basis.SourceID != databaseidentity.SourceID(
		scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, basis.RequestID) {
		return empty, dborderowner.ErrDenied
	}
	check := func(ctx context.Context) error {
		allowed, err := dborderowner.CheckDatabaseMigration(ctx, r.check, subject, basis.SourceID)
		if err != nil {
			return err
		}
		if !allowed {
			return dborderowner.ErrDenied
		}
		ok, err := r.registered(ctx, a, basis.SourceID, stamp)
		if err != nil || ctx.Err() != nil {
			if errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) {
				return dborderowner.ErrDenied
			}
			return dborderowner.ErrUnavailable
		}
		if !ok {
			return dborderowner.ErrDenied
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return empty, err
	}
	started := time.Now()
	fact, err := r.observe(ctx, basis)
	if err != nil {
		return empty, safeError(err)
	}
	until := minDeadline(fact.FreshUntil, fact.tlsValidUntil)
	if ctx.Err() != nil || fact.Basis != basis || fact.Reason != dborderstatus.PostgreSQLReady || !fact.SQLReachable ||
		fact.ObservedAt.Before(started) || !dborderstatus.FreshWindow(fact.ObservedAt, time.Now(), until) ||
		!workloaddelivery.ValidMaterialDigest(fact.migrationPrimary) {
		return empty, dborderowner.ErrUnavailable
	}
	database, err := dbordereffect.ConfirmedMigrationDatabase(r.namespace, fact.snapshot, version)
	if err != nil || database.SourceID != basis.SourceID || database.Order.Key.RequestID != basis.RequestID ||
		database.Order.DecisionID != fact.AdmissionDecisionID {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if err := check(ctx); err != nil {
		return empty, err
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return empty, dborderowner.ErrUnavailable
	}
	return NativeMigrationDatabaseObservation{Database: database, ServerLeafDERSHA256: fact.migrationPrimary,
		ObservedAt: fact.ObservedAt, FreshUntil: until, ValidUntil: fact.tlsValidUntil}, nil
}
