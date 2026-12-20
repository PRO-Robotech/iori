// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"net/http"
	"sync"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func (p databaseQualificationCaptureEnrollment) bindLocalMigrationMetadata(cnpg *AssignmentDatabaseCNPG) error {
	if cnpg.file.Migration == nil {
		return nil
	}
	if !p.ServerMetadata || p.materialGrants == nil || cnpg.migrationMetadata != nil {
		return dborderowner.ErrInvalid
	}
	credential := effectTokenFile(p.DryRunTokenFile, true)
	cnpg.migrationMetadata = func(ctx context.Context, query dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error) {
		var empty dbordereffect.CNPGMaterialRevision
		profiles, err := cnpg.qualificationReader(query.Namespace)
		if err != nil {
			return empty, err
		}
		if err := profiles.ConfirmTenantTLSGuards(ctx); err != nil {
			return empty, err
		}
		var purpose string
		switch query.Target.IssuerName {
		case dbordereffect.CNPGMigrationBrokerIssuer:
			purpose = cnpgMaterialBrokerGrant
		case dbordereffect.CNPGMigrationReplicationIssuer:
			purpose = cnpgMaterialReplicaGrant
		default:
			return empty, dborderowner.ErrDenied
		}
		var revision dbordereffect.CNPGMaterialRevision
		err = p.materialGrants.readWithGrant(ctx, cnpgMaterialGrantIntent{order: query.Order, namespace: query.Namespace,
			purpose: purpose, migration: true}, func(ctx context.Context) error {
			var err error
			revision, err = profiles.ReadMigrationSecretMetadata(ctx, query, credential)
			return err
		})
		if err != nil {
			return empty, err
		}
		return revision, profiles.ConfirmTenantTLSGuards(ctx)
	}
	return nil
}

func (p databaseQualificationCaptureEnrollment) protectedMigrationMetadataHandler(audit *cnpgAuditCutAuthority,
	caller, reader AssignmentDatabaseQualificationPeer,
) (http.Handler, error) {
	// The CNPG process can start before the Iori projections exist. Keep
	// failed enrollment retryable on subsequent authenticated requests.
	var mu sync.Mutex
	var authority *AssignmentDatabaseQualificationReadConfig
	open := func() *AssignmentDatabaseQualificationReadConfig {
		mu.Lock()
		defer mu.Unlock()
		if authority == nil {
			cfg, err := p.openServerMetadata(audit, caller)
			if err != nil {
				return nil
			}
			authority = &cfg
		}
		return authority
	}
	installation := audit.epoch.Namespace.Scope.InstallationID
	read := func(ctx context.Context, query dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error) {
		var empty dbordereffect.CNPGMaterialRevision
		if !audit.armed(ctx) {
			return empty, dborderowner.ErrUnavailable
		}
		cfg := open()
		if cfg == nil || ctx.Err() != nil || cfg.CNPG.migrationMetadata == nil {
			return empty, dborderowner.ErrUnavailable
		}
		if query.Namespace != cfg.CNPG.namespace(query.Order.Key.Scope, cfg.Registry.ClusterID) {
			return empty, dborderowner.ErrDenied
		}
		_, state, err := cfg.open(ctx, query.Order)
		if err != nil {
			return empty, err
		}
		defer state.Close()
		fact, err := state.Read(ctx, query.Order)
		if err != nil || fact.Closed || fact.Namespace != query.Namespace {
			return empty, dborderowner.ErrDenied
		}
		return cfg.CNPG.migrationMetadata(ctx, query)
	}
	issuer, err := NewAssignmentCNPGMigrationMetadataHandler(installation, caller, p.Read.Timeout.Value(), read)
	if err != nil {
		return nil, err
	}
	controller, err := NewAssignmentCNPGMigrationMetadataHandler(installation, reader, p.Read.Timeout.Value(), read)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if databaseOwnerPeerIdentity(caller.URI, caller.SPKISHA256, r.TLS) {
			issuer.ServeHTTP(w, r)
			return
		}
		controller.ServeHTTP(w, r)
	}), nil
}
