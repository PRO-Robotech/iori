//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// resolve selects an already-enrolled session from the writer's active
// inventory. The metadata request supplies only an address to look up there.
func newNativeDatabaseProviderProfileRead(installation string,
	resolve func(context.Context, dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error),
) (databaseProviderProfileRead, error) {
	if !jwsv1.ValidID(installation) || resolve == nil {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context, selection DatabaseProviderSelection) (databaseProviderProfile, error) {
		var none databaseProviderProfile
		if ctx == nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		if !validDatabaseProviderProfileSelection(installation, selection) {
			return none, dborderowner.ErrInvalid
		}
		ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
		defer cancel()
		session, err := resolve(ctx, selection.Scope)
		if ctx.Err() == nil && errors.Is(err, dborderowner.ErrNotFound) {
			return none, dborderowner.ErrNotFound
		}
		if err != nil || !matchesNativeProviderProfileSession(session, selection) {
			return none, dborderowner.ErrUnavailable
		}
		return readNativeDatabaseProviderProfile(ctx, session, selection)
	}, nil
}

func matchesNativeProviderProfileSession(session dborderbridge.NativeDatabaseProviderProfileSession, selection DatabaseProviderSelection) bool {
	return session.Scope == selection.Scope && session.TargetID == selection.TargetID && session.ComponentID == selection.ComponentID &&
		session.ClusterID == selection.ClusterID && session.Vault == selection.Vault &&
		session.VaultAudience != "" && jwsv1.ValidJTI(session.ProviderNamespaceUID) &&
		session.ReadTarget != nil && session.ConfirmWriter != nil && session.ReadProvider != nil
}

func readNativeDatabaseProviderProfile(ctx context.Context, session dborderbridge.NativeDatabaseProviderProfileSession,
	selection DatabaseProviderSelection,
) (databaseProviderProfile, error) {
	var none databaseProviderProfile
	snapshot := &databaseDirectorySnapshot{scope: session.Scope, read: session.ReadTarget}
	expires, err := snapshot.confirm(ctx, selection.Scope)
	if err != nil || !matchesNativeProviderTarget(snapshot, session, selection) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	if ctx.Err() != nil || session.ConfirmWriter(ctx, selection.Scope) != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	provider, err := session.ReadProvider(ctx)
	if err != nil || !provider.Enrollment.Valid() || !databaseProviderCurrent(ctx, provider.ValidUntil) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancelProvider := context.WithDeadline(ctx, provider.ValidUntil)
	defer cancelProvider()
	if session.ConfirmWriter(ctx, selection.Scope) != nil {
		return none, dborderowner.ErrUnavailable
	}
	if _, err := snapshot.confirm(ctx, selection.Scope); err != nil {
		return none, dborderowner.ErrUnavailable
	}
	until, _ := ctx.Deadline()
	if !databaseProviderCurrent(ctx, until) {
		return none, dborderowner.ErrUnavailable
	}
	return databaseProviderProfile{ProviderNamespaceUID: session.ProviderNamespaceUID, Enrollment: provider.Enrollment, ValidUntil: until.UTC()}, nil
}

func matchesNativeProviderTarget(snapshot *databaseDirectorySnapshot, session dborderbridge.NativeDatabaseProviderProfileSession,
	selection DatabaseProviderSelection,
) bool {
	target := snapshot.target
	key := workloadfence.Key{InstallationID: session.Scope.InstallationID, OwnerID: session.TargetID, TargetID: session.TargetID, Address: session.Scope.Address}
	current, active := currentPreparationScope(key, target)
	components := target.GetCurrent().GetSpec().GetComponents()
	if !active || len(components) != 1 || components[0].GetComponentId() != selection.ComponentID ||
		current.AssignmentGeneration != selection.AssignmentGeneration || current.SpecRevision != selection.SpecRevision ||
		target.GetCurrent().GetSpecDigest() != selection.SpecDigest {
		return false
	}
	federation, err := currentWorkloadPreparationSelection(target, session.ClusterID, session.VaultAudience)
	return err == nil && federation.serviceAccountID == selection.ServiceAccountID && federation.clientID == selection.ClientID &&
		federation.expiresAt.Equal(snapshot.until)
}

// Bind the provider profile to the owner that actually holds the writer
// session. Neither a discovery result nor an HTTP parameter selects a new
// connection, tenant, trust store or workload audience.
func nativeDatabaseWriterDirectory(owner *dborderbridge.NativeOwner, config dborderbridge.NativeOwnerConfig,
	provider NativeDatabaseProviderRuntime, probe dborderowner.DatabaseProviderProbe,
) (http.Handler, error) {
	session, err := owner.ProviderProfileSession(config, provider.Probe, provider.VaultAudience)
	if err != nil {
		return nil, err
	}
	return databaseWriterDirectoryHandler(provider, probe, session)
}

func databaseWriterDirectoryHandler(provider NativeDatabaseProviderRuntime, probe dborderowner.DatabaseProviderProbe,
	session dborderbridge.NativeDatabaseProviderProfileSession,
) (http.Handler, error) {
	scope := session.Scope
	if !validDatabaseMetadataScope(scope) || provider.VaultAudience == "" || provider.VaultAudience != session.VaultAudience ||
		session.ReadTarget == nil || session.ConfirmWriter == nil || session.ReadProvider == nil || probe == nil {
		return nil, dborderowner.ErrInvalid
	}
	resolve, err := newNativeDatabaseProviderProfileRead(scope.InstallationID,
		func(ctx context.Context, requested dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
			if requested != scope || ctx.Err() != nil {
				return dborderbridge.NativeDatabaseProviderProfileSession{}, dborderowner.ErrDenied
			}
			return session, nil
		})
	if err != nil {
		return nil, err
	}
	scopedProbe := func(ctx context.Context, requested dborderowner.Scope, class string) (time.Time, error) {
		if requested != scope || ctx.Err() != nil {
			return time.Time{}, dborderowner.ErrDenied
		}
		return probe(ctx, scope, class)
	}
	return databaseProviderDirectoryHandler(scope.InstallationID, provider, scopedProbe, resolve)
}
