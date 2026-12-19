//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// OpenDatabaseProviderSession opens read-side operations for one installed
// provider. Close belongs to the caller, including when opening fails.
type OpenDatabaseProviderSession func(context.Context, DatabaseProviderSelection) (DatabaseProviderSession, error)

// DatabaseProviderSelection pins the active target and its federated principal
// to the physical OpenBao endpoint derived for the Environment.
type DatabaseProviderSelection struct {
	Scope                dborderowner.Scope
	TargetID             string
	ClusterID            string
	ComponentID          string
	ServiceAccountID     string
	ClientID             string
	AssignmentGeneration int64
	SpecRevision         int64
	SpecDigest           string
	Vault                vaultkv.Endpoint
}

// DatabaseProviderSession carries the provider's live enrollment and scoped
// operations. Confirm rechecks the exact selection and enrollment as well as
// the session's pinned provider namespace UID and binding prefix.
type DatabaseProviderSession struct {
	Selection            DatabaseProviderSelection
	ProviderNamespaceUID string
	VaultPathPrefix      string
	Enrollment           databaseidentity.OpenBaoEnrollment
	ValidUntil           time.Time
	Probe                dborderowner.DatabaseProviderProbe
	Issue                dborderowner.IssueOpenBaoBindingCredential
	Confirm              func(context.Context, DatabaseProviderSelection, databaseidentity.OpenBaoEnrollment) error
	Close                func()
}

type databaseMetadataDirectory struct {
	primary                             vaultkv.Endpoint
	mount, component, targetID, cluster string
	load                                Database
	wal                                 store.WALAuthority
	read                                databaseMetadataTargetRead
	provider                            OpenDatabaseProviderSession
}

func (d databaseMetadataDirectory) resolve(ctx context.Context, scope dborderowner.Scope) (DatabaseMetadataScope, error) {
	if ctx == nil || ctx.Err() != nil {
		return DatabaseMetadataScope{}, dborderowner.ErrUnavailable
	}
	physical, err := d.physicalVault(scope)
	if err != nil {
		return DatabaseMetadataScope{}, err
	}
	snapshot := &databaseDirectorySnapshot{scope: scope, read: d.read}
	db, err := snapshot.resolve(ctx, d.load, d.wal)
	if err != nil {
		return DatabaseMetadataScope{}, err
	}
	return d.openProvider(ctx, snapshot, db, physical)
}

func (d databaseMetadataDirectory) physicalVault(scope dborderowner.Scope) (vaultkv.Endpoint, error) {
	var empty vaultkv.Endpoint
	origin, err := ioriclient.NormalizeOrigin(d.primary.Origin)
	if !validDatabaseMetadataScope(scope) || d.primary.Namespace != "" || d.primary.AuthMode != vaultkv.AuthProtectedOAuth ||
		err != nil || origin != d.primary.Origin || d.primary.Validate() != nil ||
		!workloaddelivery.ValidDatabaseMounts(d.primary, []string{d.mount}) ||
		!jwsv1.ValidID(d.targetID) || !jwsv1.ValidID(d.cluster) || !spec.ValidComponentID(d.component) || d.provider == nil {
		return empty, dborderowner.ErrInvalid
	}
	a := scope.Address
	physical := d.primary
	physical.KVMount = d.mount
	physical.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	if physical.Namespace == "" || physical.Validate() != nil {
		return empty, dborderowner.ErrInvalid
	}
	return physical, nil
}

func (d databaseMetadataDirectory) openProvider(ctx context.Context, snapshot *databaseDirectorySnapshot, db *pgxpool.Config,
	physical vaultkv.Endpoint,
) (DatabaseMetadataScope, error) {
	var result DatabaseMetadataScope
	if !databaseProviderCurrent(ctx, snapshot.until) || db == nil {
		return result, dborderowner.ErrUnavailable
	}
	scope, target := snapshot.scope, snapshot.target
	key := workloadfence.Key{InstallationID: scope.InstallationID, OwnerID: d.targetID, TargetID: d.targetID, Address: scope.Address}
	current, active := currentPreparationScope(key, target)
	components := target.GetCurrent().GetSpec().GetComponents()
	audience := target.GetLiveWorkloadIdentity().GetAudience()
	principal, err := currentWorkloadPreparationSelection(target, d.cluster, audience)
	if !active || len(components) != 1 || components[0].GetComponentId() != d.component ||
		audience == "" || err != nil || !principal.expiresAt.Equal(snapshot.until) {
		return result, dborderowner.ErrUnavailable
	}
	selection := DatabaseProviderSelection{
		Scope: scope, TargetID: d.targetID, ClusterID: d.cluster, ComponentID: d.component,
		ServiceAccountID: principal.serviceAccountID, ClientID: principal.clientID,
		AssignmentGeneration: current.AssignmentGeneration, SpecRevision: current.SpecRevision,
		SpecDigest: target.GetCurrent().GetSpecDigest(), Vault: physical,
	}
	opening, cancelOpen := context.WithDeadline(ctx, snapshot.until)
	defer cancelOpen()
	if opening.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	session, err := d.provider(opening, selection)
	result.Close = session.Close
	if !databaseProviderCurrent(opening, snapshot.until) {
		return result, dborderowner.ErrUnavailable
	}
	if errors.Is(err, dborderowner.ErrNotFound) {
		return result, dborderowner.ErrNotFound
	}
	until := snapshot.until
	if session.ValidUntil.Before(until) {
		until = session.ValidUntil
	}
	dataPrefix := physical.KVMount + "/data/"
	relative, underMount := strings.CutPrefix(session.VaultPathPrefix, dataPrefix)
	prefix := workloaddelivery.Reference{Path: session.VaultPathPrefix, Version: "1"}
	if err != nil || session.Selection != selection || !jwsv1.ValidJTI(session.ProviderNamespaceUID) ||
		!session.Enrollment.Valid() || !underMount || relative == "" || !prefix.Valid() ||
		session.Probe == nil || session.Issue == nil || session.Confirm == nil || !databaseProviderCurrent(opening, until) {
		return result, dborderowner.ErrUnavailable
	}
	result.Registry = dborderowner.Config{Scope: scope, ClusterID: selection.ClusterID, NamespaceUID: session.ProviderNamespaceUID,
		Vault: physical, VaultPathPrefix: session.VaultPathPrefix, EnvironmentScoped: true}
	result.Options = dborderowner.MetadataOptions{EnvironmentScoped: true, PrimaryVault: d.primary}
	result.Database = db
	result.ValidUntil = until
	result.Probe = session.boundedProbe(until)
	result.Issue = session.boundedIssuer(until, physical.KVMount+"/subkeys/"+relative+"/")
	result.Confirm = func(ctx context.Context) error {
		if !databaseProviderCurrent(ctx, until) {
			return dborderowner.ErrUnavailable
		}
		bounded, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		if err := session.Confirm(bounded, selection, session.Enrollment); err != nil || !databaseProviderCurrent(bounded, until) {
			return dborderowner.ErrUnavailable
		}
		expires, err := snapshot.confirm(bounded, scope)
		if err != nil || !expires.Equal(snapshot.until) || !databaseProviderCurrent(bounded, until) {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return result, nil
}

func (s DatabaseProviderSession) boundedProbe(until time.Time) dborderowner.DatabaseProviderProbe {
	return func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		if scope != s.Selection.Scope || class != spec.DatabaseClassPostgresSmall || !databaseProviderCurrent(ctx, until) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		bounded, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		expires, err := s.Probe(bounded, scope, class)
		if err != nil || !databaseProviderCurrent(bounded, until) || (!expires.IsZero() && !time.Now().Before(expires)) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		if deadline, _ := bounded.Deadline(); deadline.Before(expires) {
			expires = deadline
		}
		return expires, nil
	}
}

func (s DatabaseProviderSession) boundedIssuer(until time.Time, prefix string) dborderowner.IssueOpenBaoBindingCredential {
	return func(ctx context.Context, read dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
		var empty dborderowner.OpenBaoBindingCredential
		source, underPrefix := strings.CutPrefix(read.Path, prefix)
		if read.Scope != s.Selection.Scope || read.Vault != s.Selection.Vault || read.Version != "1" ||
			!underPrefix || !databaseidentity.ValidSourceID(source) || !databaseProviderCurrent(ctx, until) {
			return empty, dborderowner.ErrUnavailable
		}
		bounded, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		credential, err := s.Issue(bounded, read)
		deadline, _ := bounded.Deadline()
		if err != nil || !databaseProviderCurrent(bounded, until) || credential.Read != read || credential.Enrollment != s.Enrollment ||
			credential.Token == "" || !time.Now().Before(credential.ExpiresAt) || credential.ExpiresAt.After(deadline) {
			return empty, dborderowner.ErrUnavailable
		}
		return credential, nil
	}
}

func databaseProviderCurrent(ctx context.Context, until time.Time) bool {
	return ctx != nil && ctx.Err() == nil && time.Now().Before(until)
}
