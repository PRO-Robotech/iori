// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func (p databaseQualificationCaptureEnrollment) readMigrationBroker(ctx context.Context, audit *cnpgAuditCutAuthority,
	cfg AssignmentDatabaseQualificationReadConfig, db dbordereffect.CNPGMigrationDatabase,
) (dbordereffect.CNPGMigrationBrokerPEM, error) {
	var empty dbordereffect.CNPGMigrationBrokerPEM
	order, ns := db.Order, db.Namespace
	if cfg.CNPG.file.Migration == nil || cfg.CNPG.migrationMetadata == nil ||
		ns != cfg.CNPG.namespace(order.Key.Scope, cfg.Registry.ClusterID) {
		return empty, dborderowner.ErrDenied
	}
	_, authority, err := cfg.open(ctx, order)
	if err != nil {
		return empty, err
	}
	defer authority.Close()
	state, err := authority.Read(ctx, order)
	if err != nil || state.Namespace != ns || !state.Frozen || (!state.Closed && !jwsv1.ValidJTI(state.TLSSecretUID)) {
		return empty, dborderowner.ErrDenied
	}
	plan, err := authority.ReadFrozenPlan(ctx, order)
	if err != nil || plan.Digest != db.ProviderPlanDigest {
		return empty, dborderowner.ErrDenied
	}
	profiles, err := cfg.CNPG.qualificationReader(ns)
	if err != nil {
		return empty, err
	}
	profile, err := profiles.Read(ctx)
	if err != nil || !profile.MigrationBootstrap {
		return empty, dborderowner.ErrDenied
	}
	certificate, err := profiles.ReadServerCertificate(ctx, profile, order)
	if err != nil || (!state.Closed && certificate.Secret.Item.UID != state.TLSSecretUID) {
		return empty, dborderowner.ErrDenied
	}
	var brokerMetadata dborderbridge.CNPGMigrationSecretQuery
	var brokerRevision dbordereffect.CNPGMaterialRevision
	current, err := profiles.MigrationReader(dborderbridge.CNPGQualificationMigrationConfig{
		CNPGMigrationInstallation: *cfg.CNPG.file.Migration,
		ReadClientSecret: func(ctx context.Context, query dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error) {
			revision, err := cfg.CNPG.migrationMetadata(ctx, query)
			if err == nil && query.Target.IssuerName == dbordereffect.CNPGMigrationBrokerIssuer {
				brokerMetadata, brokerRevision = query, revision
			}
			return revision, err
		},
	})
	if err != nil {
		return empty, err
	}
	observation, err := current(ctx, profile, order)
	if err != nil || observation.ServerTLSSecret != certificate.Secret.Item {
		return empty, dborderowner.ErrDenied
	}
	target, err := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
	if err != nil {
		return empty, err
	}
	q := dbordereffect.CNPGMaterialQuery{Namespace: ns, CASecret: profile.AccountCA.CASecret.Name,
		CASecretUID: profile.AccountCA.CASecret.UID, TLSSecret: certificate.Secret.Item,
		Cluster:        dbordereffect.CNPGMaterialItem{Name: target.ClusterName, UID: db.Resources.DatabaseClusterUID},
		Database:       dbordereffect.CNPGMaterialItem{Name: target.DatabaseName, UID: db.Resources.DatabaseUID},
		RuntimeRole:    dbordereffect.CNPGMaterialItem{Name: target.RuntimeRoleName, UID: db.Resources.RuntimeRoleUID},
		PasswordSecret: target.RuntimeRoleName + "-password",
	}
	reader, err := p.orderMaterialReader(audit.epoch.APIServer, cfg.CNPG, q, profile, profiles.Read, certificate)
	if err != nil {
		return empty, err
	}
	var reply dbordereffect.CNPGMigrationBrokerPEM
	delivered := false
	defer func() {
		if !delivered {
			clear(reply.TLSKey)
		}
	}()
	if err := p.materialGrants.readWithGrant(ctx, cnpgMaterialGrantIntent{order: order, namespace: ns,
		purpose: cnpgMaterialMigrationGrant, migration: true}, func(ctx context.Context) error {
		var err error
		reply, err = reader.ReadMigrationBrokerPEM(ctx, db, plan, observation, brokerRevision, certificate.LeafDERSHA256)
		return err
	}); err != nil {
		return empty, err
	}
	revision, err := cfg.CNPG.migrationMetadata(ctx, brokerMetadata)
	if err != nil || revision != brokerRevision {
		return empty, dborderowner.ErrUnavailable
	}
	latest, err := profiles.ReadServerCertificate(ctx, profile, order)
	if err != nil || latest.Secret != certificate.Secret || latest.Certificate != certificate.Certificate ||
		latest.Request != certificate.Request || latest.LeafDERSHA256 != certificate.LeafDERSHA256 {
		return empty, dborderowner.ErrUnavailable
	}
	after, err := authority.Read(ctx, order)
	if err != nil || state != after || ctx.Err() != nil || !time.Now().Before(authority.ValidUntil()) {
		return empty, dborderowner.ErrUnavailable
	}
	delivered = true
	return reply, nil
}
