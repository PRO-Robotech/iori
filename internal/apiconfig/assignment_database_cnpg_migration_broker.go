// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const assignmentCNPGMigrationBrokerPath = "/internal/iori/v1/cnpg-migration-broker-tls"
const cnpgMigrationBrokerRequestLimit = 8 << 10
const cnpgMigrationBrokerResponseLimit = 192 << 10

type cnpgMigrationBrokerRequest struct {
	Version   int
	Challenge string
	Database  dbordereffect.CNPGMigrationDatabase
}

type cnpgMigrationBrokerResponse struct {
	Request  cnpgMigrationBrokerRequest
	Material dbordereffect.CNPGMigrationBrokerPEM
}

// OpenAssignmentCNPGMigrationMachineTLS reuses the installed proxy-to-capture
// mTLS route. The proxy uses these machine credentials only inside the
// migration broker. Workloads receive the broker's short-lived SQL login.
func OpenAssignmentCNPGMigrationMachineTLS(endpoint AssignmentDatabaseQualificationEndpoint, timeout time.Duration) (
	dbordereffect.ReadCNPGMigrationMachineTLS, error,
) {
	transport, err := endpoint.load(timeout)
	if err != nil {
		return nil, err
	}
	return newCNPGMigrationMachineTLSClient(transport)
}

func newCNPGMigrationMachineTLSClient(transport ownerhttp.Config) (dbordereffect.ReadCNPGMigrationMachineTLS, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = assignmentCNPGMigrationBrokerPath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = cnpgMigrationBrokerRequestLimit, cnpgMigrationBrokerResponseLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, database dbordereffect.CNPGMigrationDatabase) (dbordereffect.CNPGMigrationMachineTLS, error) {
		var empty dbordereffect.CNPGMigrationMachineTLS
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		req := cnpgMigrationBrokerRequest{Version: 1, Challenge: challenge.String(), Database: database}
		body, err := json.Marshal(req)
		if err != nil {
			return empty, dborderowner.ErrInvalid
		}
		raw, err := client.Post(ctx, body)
		defer clear(raw)
		if err != nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		var reply cnpgMigrationBrokerResponse
		defer func() { clear(reply.Material.TLSKey) }()
		if json.Unmarshal(raw, &reply) != nil || reply.Request != req {
			return empty, dborderowner.ErrDenied
		}
		wire, err := json.Marshal(reply)
		defer clear(wire)
		if err != nil || !bytes.Equal(raw, wire) {
			return empty, dborderowner.ErrDenied
		}
		return reply.Material.MachineTLS(database)
	}, nil
}

func (p databaseQualificationCaptureEnrollment) protectedMigrationBrokerHandler(audit *cnpgAuditCutAuthority,
	caller AssignmentDatabaseQualificationPeer,
) http.Handler {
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
	return qualificationOwnerHandler(assignmentCNPGMigrationBrokerPath, cnpgMigrationBrokerRequestLimit, p.Read.Timeout.Value(), caller,
		func(ctx context.Context, raw []byte) ([]byte, error) {
			var req cnpgMigrationBrokerRequest
			if !decodeDatabaseOwnerPacket(raw, &req) || req.Version != 1 || !jwsv1.ValidJTI(req.Challenge) {
				return nil, dborderowner.ErrInvalid
			}
			if !audit.armed(ctx) {
				return nil, dborderowner.ErrUnavailable
			}
			cfg := open()
			if cfg == nil || ctx.Err() != nil {
				return nil, dborderowner.ErrUnavailable
			}
			material, err := p.readMigrationBroker(ctx, audit, *cfg, req.Database)
			defer clear(material.TLSKey)
			if err != nil {
				return nil, err
			}
			if ctx.Err() != nil {
				return nil, dborderowner.ErrUnavailable
			}
			raw, err = json.Marshal(cnpgMigrationBrokerResponse{Request: req, Material: material})
			if err != nil || len(raw) > cnpgMigrationBrokerResponseLimit {
				clear(raw)
				return nil, dborderowner.ErrUnavailable
			}
			return raw, nil
		})
}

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
