//go:build linux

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
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// The proxy uses its existing read-only API identity. It never receives a
// controller key or a caller-selected controller ID, audience or SQL login.
func (o *nativeWorkloadObservation) databaseMetadataTargets(component string) (databaseMetadataTargetRead, error) {
	if o == nil || !spec.ValidComponentID(component) || !jwsv1.ValidID(o.cluster) || o.profile.VaultAudience == "" {
		return nil, dborderowner.ErrInvalid
	}
	api, err := vaultgrant.NewDatabaseTargetClient(o.target, o.installation, o.vaultProfile, o.config.TargetID)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return o.installedDatabaseTarget(component, api.ReadDatabaseTarget), nil
}

func (o *nativeWorkloadObservation) installedDatabaseTarget(component string,
	read func(context.Context, store.Address) (*ioriv1.ControllerTarget, error),
) databaseMetadataTargetRead {
	return func(ctx context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		if ctx == nil || ctx.Err() != nil || read == nil {
			return nil, dborderowner.ErrUnavailable
		}
		if !validDatabaseMetadataScope(scope) || scope.InstallationID != o.installation {
			return nil, dborderowner.ErrNotFound
		}
		target, err := read(ctx, scope.Address)
		switch {
		case ctx.Err() != nil:
			return nil, dborderowner.ErrUnavailable
		case errors.Is(err, vaultgrant.ErrWorkloadTargetWithdrawn):
			return nil, dborderowner.ErrNotFound
		case err != nil:
			return nil, dborderowner.ErrUnavailable
		}
		key := workloadfence.Key{InstallationID: o.installation, OwnerID: o.config.TargetID,
			TargetID: o.config.TargetID, Address: scope.Address}
		current, active := currentPreparationScope(key, target)
		components := target.GetCurrent().GetSpec().GetComponents()
		if !active || current.AssignmentGeneration != 1 || len(components) != 1 ||
			components[0].GetComponentId() != component ||
			!slices.Equal(target.GetTrustedBuildState().GetRequiredPlatforms(), []string{"linux/amd64"}) {
			return nil, dborderowner.ErrUnavailable
		}
		if _, err := currentWorkloadPreparationSelection(target, o.cluster, o.profile.VaultAudience); err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		return target, nil
	}
}

// A snapshot belongs to a single request. The second observation must describe
// the same assignment, spec and federated principal, including its validity.
type databaseDirectorySnapshot struct {
	scope  dborderowner.Scope
	read   databaseMetadataTargetRead
	target *ioriv1.ControllerTarget
	until  time.Time
}

func (s *databaseDirectorySnapshot) confirm(ctx context.Context, scope dborderowner.Scope) (time.Time, error) {
	if ctx == nil || ctx.Err() != nil || s.read == nil || scope != s.scope ||
		(s.target != nil && !time.Now().Before(s.until)) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	current, err := s.read(ctx, scope)
	if err != nil {
		return time.Time{}, err
	}
	expiry := current.GetLiveWorkloadIdentity().GetExpiresAt()
	if ctx.Err() != nil || expiry.CheckValid() != nil || !time.Now().Before(expiry.AsTime()) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	if s.target == nil {
		s.target = proto.CloneOf(current)
		s.until = expiry.AsTime()
	} else if !proto.Equal(s.target, current) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return s.until, nil
}

// resolve uses the directory only to obtain the current immutable role pair.
// Each read opens its own metadata-only pool. The directory connection is
// closed by ResolveScopeDirectory before the new session is established.
func (s *databaseDirectorySnapshot) resolve(ctx context.Context, source Database, wal store.WALAuthority) (*pgxpool.Config, error) {
	if ctx == nil || ctx.Err() != nil || wal == nil || !validDatabaseMetadataScope(s.scope) || s.target != nil || s.read == nil {
		return nil, dborderowner.ErrInvalid
	}
	base, err := source.Load()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	directory, err := databaseOrderComponentLogin(base, databaseOrderDirectory)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	pair, err := dborderowner.ResolveScopeDirectory(ctx, directory, s.scope, wal, s.confirm)
	if err != nil {
		return nil, err
	}
	return s.reader(base, pair)
}

func (s *databaseDirectorySnapshot) reader(base *pgxpool.Config, pair dborderowner.ScopeEnrollment) (*pgxpool.Config, error) {
	writer, reader, err := dborderowner.ScopeProviderLoginNames(s.scope, pair.Generation)
	if err != nil || pair.Scope != s.scope || writer != pair.Writer.Name || reader != pair.Reader.Name ||
		pair.Reader.OID == 0 || pair.Writer.OID == 0 || pair.Reader.OID == pair.Writer.OID ||
		s.target == nil || !time.Now().Before(s.until) {
		return nil, dborderowner.ErrUnavailable
	}
	cfg, err := databaseOrderComponentLogin(base, databaseOrderDirectory)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	cfg.ConnConfig.User = reader
	previous := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if ctx.Err() != nil || conn == nil || !time.Now().Before(s.until) {
			return dborderowner.ErrUnavailable
		}
		if previous != nil {
			if err := previous(ctx, conn); err != nil {
				return err
			}
		}
		// Detect a role that was dropped and recreated under the same name.
		// OpenMetadataReader separately verifies privileges and scope_matches.
		const query = "SELECT session_user = $1::name AND current_user = session_user " +
			"AND NOT pg_catalog.pg_is_in_recovery() AND EXISTS (SELECT FROM pg_catalog.pg_roles " +
			"WHERE rolname = session_user AND oid = $2::oid AND rolcanlogin)"
		var allowed bool
		if err := conn.QueryRow(ctx, query, reader, pair.Reader.OID).Scan(&allowed); err != nil ||
			!allowed || !time.Now().Before(s.until) || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return cfg, nil
}
