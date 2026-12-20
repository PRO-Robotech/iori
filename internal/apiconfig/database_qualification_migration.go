// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const AssignmentCNPGMigrationMetadataPath = "/internal/iori/v1/cnpg-migration-client-tls-metadata"
const cnpgMigrationMetadataLimit = 8 << 10

type AssignmentCNPGMigrationQualificationReadProfile struct {
	BootstrapUID string                                  `json:"bootstrapUid"`
	Replication  dborderbridge.CNPGMigrationIssuerPin    `json:"replicationIssuer"`
	Broker       dborderbridge.CNPGMigrationIssuerPin    `json:"brokerIssuer"`
	Metadata     AssignmentDatabaseQualificationEndpoint `json:"metadata"`
}

func (p AssignmentCNPGMigrationQualificationReadProfile) load(timeout time.Duration) (*dborderbridge.CNPGQualificationMigrationConfig, error) {
	transport, err := p.Metadata.load(timeout)
	if err != nil {
		return nil, err
	}
	reader, err := newAssignmentCNPGMigrationMetadataClient(transport)
	if err != nil {
		return nil, err
	}
	return &dborderbridge.CNPGQualificationMigrationConfig{BootstrapUID: p.BootstrapUID, Replication: p.Replication,
		Broker: p.Broker, ReadClientSecret: reader}, nil
}

type cnpgMigrationMetadataRequest struct {
	Version   int                                    `json:"version"`
	Challenge string                                 `json:"challenge"`
	Query     dborderbridge.CNPGMigrationSecretQuery `json:"query"`
}

type cnpgMigrationMetadataResponse struct {
	Request  cnpgMigrationMetadataRequest       `json:"request"`
	Revision dbordereffect.CNPGMaterialRevision `json:"revision"`
}

func newAssignmentCNPGMigrationMetadataClient(transport ownerhttp.Config) (
	func(context.Context, dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error), error,
) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = AssignmentCNPGMigrationMetadataPath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = cnpgMigrationMetadataLimit, cnpgMigrationMetadataLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, query dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error) {
		var empty dbordereffect.CNPGMaterialRevision
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		req := cnpgMigrationMetadataRequest{Version: 1, Challenge: challenge.String(), Query: query}
		body, err := json.Marshal(req)
		if err != nil {
			return empty, dborderowner.ErrInvalid
		}
		raw, err := client.Post(ctx, body)
		if err != nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		var reply cnpgMigrationMetadataResponse
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Request != req || !matchesMigrationMetadata(query, reply.Revision) {
			return empty, dborderowner.ErrDenied
		}
		return reply.Revision, nil
	}, nil
}

// NewAssignmentCNPGMigrationMetadataHandler pins the private caller to the
// installed named Secret metadata readback. The installed callback confirms
// the order's live qualification state before reading the Kubernetes object.
func NewAssignmentCNPGMigrationMetadataHandler(installation string, caller AssignmentDatabaseQualificationPeer, timeout time.Duration,
	read func(context.Context, dborderbridge.CNPGMigrationSecretQuery) (dbordereffect.CNPGMaterialRevision, error),
) (http.Handler, error) {
	if !jwsv1.ValidID(installation) || !ownerhttp.ValidPeerURI(caller.URI) || caller.SPKISHA256 == ([sha256.Size]byte{}) ||
		timeout <= 0 || timeout > qualificationMaxTimeout || read == nil {
		return nil, dborderowner.ErrInvalid
	}
	return qualificationOwnerHandler(AssignmentCNPGMigrationMetadataPath, cnpgMigrationMetadataLimit, timeout, caller,
		func(ctx context.Context, raw []byte) ([]byte, error) {
			var req cnpgMigrationMetadataRequest
			if !decodeDatabaseOwnerPacket(raw, &req) || req.Version != 1 || !jwsv1.ValidJTI(req.Challenge) {
				return nil, dborderowner.ErrInvalid
			}
			query := req.Query
			if !validCNPGQualificationOrder(installation, query.Order) || query.Namespace.Scope != query.Order.Key.Scope ||
				!jwsv1.ValidJTI(query.CertificateUID) || query.Revision <= 0 {
				return nil, dborderowner.ErrDenied
			}
			revision, err := read(ctx, query)
			if err != nil || ctx.Err() != nil {
				return nil, dborderowner.ErrUnavailable
			}
			if !matchesMigrationMetadata(query, revision) {
				return nil, dborderowner.ErrDenied
			}
			return json.Marshal(cnpgMigrationMetadataResponse{Request: req, Revision: revision})
		}), nil
}

func matchesMigrationMetadata(query dborderbridge.CNPGMigrationSecretQuery, revision dbordereffect.CNPGMaterialRevision) bool {
	return revision.Item.Name == query.Target.Name && jwsv1.ValidJTI(revision.Item.UID) &&
		revision.Item.UID != query.CertificateUID && revision.Item.UID != query.Namespace.NamespaceUID &&
		jwsv1.ValidID(revision.ResourceVersion) && revision.ResourceVersion != "0"
}
