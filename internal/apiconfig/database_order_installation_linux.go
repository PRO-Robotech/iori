//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativeDatabaseInstallationDirectory serves the metadata owner before any
// tenant has a running workload. CheckCNPG uses the installed namespace,
// guard and writer. CheckOpenBao verifies the parent enrollment authorities.
// Neither check creates tenant resources or consumes an order permit.
type NativeDatabaseInstallationDirectory struct {
	InstallationID     string
	Provider           NativeDatabaseProviderRuntime
	ControllerDatabase Database
	WAL                store.WALAuthority
	AdmissionPeer      *AssignmentDatabaseAdmissionProviderPeer
	PublicationPeer    *AssignmentDatabasePublicationPeer
	StatusPeer         *AssignmentDatabaseStatusPeer
	ReadStatus         dborderstatus.Reader
	CheckCNPG          func(context.Context, dborderowner.Scope) (time.Time, error)
	CheckOpenBao       func(context.Context) (time.Time, error)
	// ResolveWriter looks up an active session. It must never open a new
	// writer or register a scope based on a request from the metadata peer.
	ResolveWriter      func(context.Context, dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error)
	publicationWriters *activeDatabaseWriterSessions
}

// OpenNativeDatabaseInstallationDirectory prepares one private TLS listener.
// Before assignment only the offer route can succeed. Profile reads always
// require the exact current writer, workload identity and WAL confirmation.
func OpenNativeDatabaseInstallationDirectory(cfg NativeDatabaseInstallationDirectory) (*http.Server, error) {
	if cfg.WAL == nil || cfg.ControllerDatabase.DSNFile == "" || cfg.ControllerDatabase.CAFile == "" {
		return nil, dborderowner.ErrInvalid
	}
	server, err := databaseProviderProbeListener(cfg.Provider)
	if err != nil {
		return nil, err
	}
	server.Handler, err = cfg.handler(func(ctx context.Context) error {
		return checkDatabaseRegistrar(ctx, cfg.ControllerDatabase, cfg.WAL, cfg.InstallationID)
	})
	if err != nil {
		return nil, err
	}
	if cfg.AdmissionPeer != nil {
		if err := cfg.AdmissionPeer.checkTLS(server, cfg.Provider); err != nil {
			return nil, err
		}
	}
	if cfg.PublicationPeer != nil {
		route, err := newDatabasePublicationDirectory(cfg.InstallationID, *cfg.PublicationPeer, cfg.Provider, cfg.AdmissionPeer, cfg.publicationWriters)
		if err != nil {
			return nil, err
		}
		if err := route.attach(server); err != nil {
			return nil, err
		}
	}
	if cfg.StatusPeer != nil {
		if cfg.PublicationPeer == nil {
			return nil, dborderowner.ErrInvalid
		}
		if err := attachDatabaseOrderStatus(server, cfg.InstallationID, *cfg.StatusPeer, cfg.Provider, cfg.AdmissionPeer,
			cfg.PublicationPeer, cfg.ReadStatus); err != nil {
			return nil, err
		}
	}

	return server, nil
}

func (cfg NativeDatabaseInstallationDirectory) handler(checkRegistry func(context.Context) error) (http.Handler, error) {
	if !jwsv1.ValidID(cfg.InstallationID) || cfg.Provider.VaultAudience == "" || checkRegistry == nil ||
		cfg.CheckCNPG == nil || cfg.CheckOpenBao == nil || cfg.ResolveWriter == nil {
		return nil, dborderowner.ErrInvalid
	}
	read, err := newNativeDatabaseProviderProfileRead(cfg.InstallationID,
		func(ctx context.Context, scope dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
			session, err := cfg.ResolveWriter(ctx, scope)
			if err != nil {
				return dborderbridge.NativeDatabaseProviderProfileSession{}, err
			}
			if session.Scope != scope || session.VaultAudience != cfg.Provider.VaultAudience {
				return dborderbridge.NativeDatabaseProviderProfileSession{}, dborderowner.ErrDenied
			}
			return session, nil
		})
	if err != nil {
		return nil, err
	}
	offers := make(chan struct{}, databaseMetadataConcurrentScopes)
	probe := func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		if !validDatabaseMetadataScope(scope) || scope.InstallationID != cfg.InstallationID {
			return time.Time{}, dborderowner.ErrDenied
		}
		if class != spec.DatabaseClassPostgresSmall {
			return time.Time{}, nil
		}
		select {
		case offers <- struct{}{}:
			defer func() { <-offers }()
		default:
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return dborderbridge.CheckDatabaseProviderComponents(ctx, checkRegistry,
			func(ctx context.Context) (time.Time, error) { return cfg.CheckCNPG(ctx, scope) }, cfg.CheckOpenBao)
	}
	handler, err := databaseProviderDirectoryHandler(cfg.InstallationID, cfg.Provider, probe, read)
	if err != nil || cfg.AdmissionPeer == nil {
		return handler, err
	}
	return cfg.AdmissionPeer.restrict(cfg.InstallationID, cfg.Provider, probe, read, handler)
}
