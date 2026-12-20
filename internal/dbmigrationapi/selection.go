// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbmigrationapi

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type migrationView struct {
	target     dbordereffect.CNPGMigrationTarget
	digest     string
	serverLeaf string
}

type migrationDeclaration struct {
	job               dbordereffect.CNPGMigrationJob
	database          store.Address
	requestID         string
	registeredVersion string
}

func (a *Authority) inspect(ctx context.Context, actor access.Actor, address store.Address) (migrationView, error) {
	if err := a.checkJob(ctx, actor, address.EnvironmentID); err != nil {
		return migrationView{}, err
	}
	declared, err := a.readDeclaration(ctx, address)
	if err != nil {
		return migrationView{}, err
	}
	source := a.sourceID(declared.database, declared.requestID)
	if err := a.checkDatabase(ctx, actor, source); err != nil {
		return migrationView{}, err
	}
	fact, err := a.readPrimary(ctx, actor.SubjectID, declared.database, declared.requestID, declared.registeredVersion)
	if err != nil {
		return migrationView{}, err
	}
	target := dbordereffect.CNPGMigrationTarget{Job: declared.job, Database: fact.Database}
	digest, err := dbordereffect.CNPGMigrationTargetDigest(target)
	if err != nil {
		return migrationView{}, dborderowner.ErrUnavailable
	}
	return migrationView{target: target, digest: digest, serverLeaf: fact.ServerLeafDERSHA256}, nil
}

func (a *Authority) readDeclaration(ctx context.Context, address store.Address) (migrationDeclaration, error) {
	target, err := a.source.ReadInstallationJobTarget(ctx, a.cfg.Installation, address)
	if err != nil {
		return migrationDeclaration{}, err
	}
	if target == nil {
		return migrationDeclaration{}, jobledger.ErrStale
	}
	scope := jobledger.Scope{InstallationID: a.cfg.InstallationID, OwnerID: a.cfg.OwnerID,
		TargetID: a.cfg.Installation.TargetID, Address: address}
	definition, err := controllertarget.InstalledJobDefinition(target, scope, a.cfg.Installation.ControllerSubjectID, a.cfg.ClusterID, a.cfg.Audience)
	if err != nil {
		return migrationDeclaration{}, err
	}
	// InstalledJobDefinition confirmed that the normalized spec has one Job.
	component := definition.Current.GetSpec().GetComponents()[0]
	migration := component.GetDatabaseMigration()
	if migration == nil || !jwsv1.ValidEnvironmentID(migration.GetEnvironmentId()) ||
		migration.GetEnvironmentId() == address.EnvironmentID || !databaseidentity.ValidRequestID(migration.GetRequestId()) {
		return migrationDeclaration{}, jobledger.ErrStale
	}
	version := migration.GetRegisteredVersion()
	stamp, valid := databaseidentity.RegistrationTime(version)
	if !valid || stamp.After(time.Now()) {
		return migrationDeclaration{}, jobledger.ErrStale
	}
	image, err := spec.ParseImage(component.GetImage())
	if err != nil || ctx.Err() != nil {
		return migrationDeclaration{}, dborderowner.ErrUnavailable
	}
	dbAddress := address
	dbAddress.EnvironmentID = migration.GetEnvironmentId()
	return migrationDeclaration{
		job: dbordereffect.CNPGMigrationJob{Key: definition.Key, Gate: definition.Gate,
			SpecDigest: definition.Current.GetSpecDigest(), DefinitionDigest: definition.DefinitionDigest, ImageDigest: image.Digest},
		database: dbAddress, requestID: migration.GetRequestId(), registeredVersion: version,
	}, nil
}

func (a *Authority) sourceID(address store.Address, requestID string) string {
	return databaseidentity.SourceID(a.cfg.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, requestID)
}

func (a *Authority) readPrimary(ctx context.Context, subject string, address store.Address, requestID, version string,
) (dborderbridge.NativeMigrationDatabaseObservation, error) {
	var empty dborderbridge.NativeMigrationDatabaseObservation
	basis, err := a.source.ReadMigrationDatabaseBasis(ctx, address, requestID)
	if err != nil {
		return empty, err
	}
	key := dborderowner.Key{Scope: dborderowner.Scope{InstallationID: a.cfg.InstallationID, Address: address}, RequestID: requestID}
	if basis.InstallationID != key.Scope.InstallationID || basis.Address != address || basis.RequestID != requestID ||
		basis.SourceID != a.sourceID(address, requestID) {
		return empty, dborderowner.ErrUnavailable
	}
	if ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	started := time.Now()
	fact, err := a.cfg.ReadDatabase(ctx, subject, basis, version)
	if err != nil {
		return empty, err
	}
	db := fact.Database
	if db.Order.Key != key || db.SourceID != basis.SourceID || db.RegisteredVersion != version ||
		db.Namespace.Scope != key.Scope || db.Namespace.ClusterID != a.cfg.ClusterID || ctx.Err() != nil ||
		!workloaddelivery.ValidMaterialDigest(fact.ServerLeafDERSHA256) ||
		!freshObservation(started, fact.ObservedAt, fact.FreshUntil, fact.ValidUntil) {
		return empty, dborderowner.ErrUnavailable
	}
	return fact, nil
}

func (a *Authority) currentState(subject string, view migrationView) (dbordereffect.ReadCNPGMigrationState, error) {
	job, db := view.target.Job, view.target.Database
	dbKey := db.Order.Key
	state, err := a.cfg.StateReader(func(ctx context.Context, key jobledger.Key) (dbordereffect.CNPGMigrationJob, error) {
		if key != job.Key {
			return dbordereffect.CNPGMigrationJob{}, dborderowner.ErrDenied
		}
		declared, err := a.readDeclaration(ctx, key.Address)
		if err != nil {
			return dbordereffect.CNPGMigrationJob{}, err
		}
		if declared.job != job || declared.database != dbKey.Scope.Address ||
			declared.requestID != dbKey.RequestID || declared.registeredVersion != db.RegisteredVersion {
			return dbordereffect.CNPGMigrationJob{}, jobledger.ErrStale
		}
		return declared.job, nil
	}, func(ctx context.Context, checkedSubject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		var empty dborderbridge.NativeMigrationDatabaseObservation
		if subject != checkedSubject || order != db.Order || version != db.RegisteredVersion {
			return empty, dborderowner.ErrDenied
		}
		fact, err := a.readPrimary(ctx, subject, dbKey.Scope.Address, dbKey.RequestID, version)
		if err != nil {
			return empty, err
		}
		if fact.Database != db || fact.ServerLeafDERSHA256 != view.serverLeaf {
			return empty, jobledger.ErrStale
		}
		return fact, nil
	})
	if err != nil || state == nil {
		return nil, dborderowner.ErrUnavailable
	}
	return func(ctx context.Context, checkedSubject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
		var empty dbordereffect.CNPGMigrationState
		if subject != checkedSubject || key != job.Key || order != db.Order || version != db.RegisteredVersion {
			return empty, dborderowner.ErrDenied
		}
		started := time.Now()
		fact, err := state(ctx, subject, key, order, version)
		if err != nil {
			return empty, err
		}
		if fact.Target != view.target || fact.ServerLeafDERSHA256 != view.serverLeaf {
			return empty, jobledger.ErrStale
		}
		if ctx.Err() != nil || !freshObservation(started, fact.ObservedAt, fact.FreshUntil, fact.ValidUntil) {
			return empty, dborderowner.ErrUnavailable
		}
		return fact, nil
	}, nil
}

func freshObservation(started, observedAt, freshUntil, validUntil time.Time) bool {
	return !observedAt.Before(started) && dborderstatus.FreshWindow(observedAt, time.Now(), freshUntil) &&
		freshUntil.Sub(observedAt) <= dborderowner.DatabaseProviderProbeLifetime && !validUntil.Before(freshUntil)
}
