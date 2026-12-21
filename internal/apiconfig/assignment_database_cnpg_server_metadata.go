// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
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

const AssignmentCNPGServerMetadataPath = "/internal/iori/v1/cnpg-server-tls-metadata"
const assignmentCNPGServerMetadataLimit = 8 << 10

type cnpgServerMetadataRequest struct {
	Version   int                                      `json:"version"`
	Query     dborderbridge.CNPGServerCertificateQuery `json:"query"`
	Challenge string                                   `json:"challenge"`
}

type cnpgServerMetadataResponse struct {
	Request  cnpgServerMetadataRequest          `json:"request"`
	Revision dbordereffect.CNPGMaterialRevision `json:"revision"`
}

func newAssignmentCNPGServerMetadataClient(transport ownerhttp.Config) (dborderbridge.ReadCNPGServerCertificate, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = AssignmentCNPGServerMetadataPath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = assignmentCNPGServerMetadataLimit, assignmentCNPGServerMetadataLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, query dborderbridge.CNPGServerCertificateQuery) (dbordereffect.CNPGMaterialRevision, error) {
		var empty dbordereffect.CNPGMaterialRevision
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		req := cnpgServerMetadataRequest{Version: 1, Query: query, Challenge: challenge.String()}
		body, err := json.Marshal(req)
		if err != nil {
			return empty, dborderowner.ErrInvalid
		}
		raw, err := client.Post(ctx, body)
		if err != nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		var response cnpgServerMetadataResponse
		if !decodeDatabaseOwnerPacket(raw, &response) || response.Request != req ||
			response.Revision.Item.Name != query.Secret.Name || !jwsv1.ValidJTI(response.Revision.Item.UID) ||
			query.Secret.UID != "" && response.Revision.Item.UID != query.Secret.UID ||
			!jwsv1.ValidID(response.Revision.ResourceVersion) || response.Revision.ResourceVersion == "0" {
			return empty, dborderowner.ErrDenied
		}
		return response.Revision, nil
	}, nil
}

func (p databaseQualificationCaptureEnrollment) mountServerMetadata(server *http.Server, audit *cnpgAuditCutAuthority,
	caller AssignmentDatabaseQualificationPeer, verifyAuditReader func(tls.ConnectionState) error,
) error {
	if !p.ServerMetadata {
		return nil
	}
	if verifyAuditReader == nil {
		return dborderowner.ErrInvalid
	}
	handler := p.protectedServerMetadataHandler(audit, caller, verifyAuditReader)
	return mountQualificationAuthority(server, AssignmentCNPGServerMetadataPath, caller, handler)
}

func (p databaseQualificationCaptureEnrollment) protectedServerMetadataHandler(audit *cnpgAuditCutAuthority,
	caller AssignmentDatabaseQualificationPeer, verifyAuditReader func(tls.ConnectionState) error,
) http.Handler {
	var mu sync.Mutex
	var authority *AssignmentDatabaseQualificationReadConfig
	read := func(ctx context.Context, raw []byte) ([]byte, error) {
		var request cnpgServerMetadataRequest
		if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || !jwsv1.ValidJTI(request.Challenge) {
			return nil, dborderowner.ErrInvalid
		}
		if !audit.armed(ctx) {
			return nil, dborderowner.ErrUnavailable
		}
		mu.Lock()
		if authority == nil {
			cfg, err := p.openServerMetadata(audit, caller)
			if err != nil {
				mu.Unlock()
				return nil, err
			}
			authority = &cfg
		}
		cfg := *authority
		mu.Unlock()
		current, err := readCNPGServerCertificateMetadata(ctx, cfg, request.Query)
		if err != nil {
			return nil, err
		}
		return json.Marshal(cnpgServerMetadataResponse{Request: request, Revision: current})
	}
	capture := qualificationOwnerHandler(AssignmentCNPGServerMetadataPath, assignmentCNPGServerMetadataLimit, p.Read.Timeout.Value(), caller, read)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if databaseOwnerPeerIdentity(caller.URI, caller.SPKISHA256, r.TLS) {
			capture.ServeHTTP(w, r)
			return
		}
		if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) || verifyAuditReader(*r.TLS) != nil {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		peer := AssignmentDatabaseQualificationPeer{URI: leaf.URIs[0].String(), SPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
		qualificationOwnerHandler(AssignmentCNPGServerMetadataPath, assignmentCNPGServerMetadataLimit, p.Read.Timeout.Value(), peer, read).ServeHTTP(w, r)
	})
}

func readCNPGServerCertificateMetadata(ctx context.Context, cfg AssignmentDatabaseQualificationReadConfig,
	query dborderbridge.CNPGServerCertificateQuery,
) (dbordereffect.CNPGMaterialRevision, error) {
	var empty dbordereffect.CNPGMaterialRevision
	if !validCNPGQualificationOrder(cfg.Registry.InstallationID, query.Order) ||
		query.Namespace != cfg.CNPG.namespace(query.Order.Key.Scope, cfg.Registry.ClusterID) {
		return empty, dborderowner.ErrDenied
	}
	_, state, err := cfg.open(ctx, query.Order)
	if err != nil {
		return empty, err
	}
	defer state.Close()
	fact, err := state.Read(ctx, query.Order)
	if err != nil || ctx.Err() != nil || fact.Closed || !jwsv1.ValidJTI(fact.TLSSecretUID) {
		return empty, dborderowner.ErrDenied
	}
	current, err := cfg.CNPG.serverCertificate(ctx, query)
	if err != nil || current.Item.UID != fact.TLSSecretUID || ctx.Err() != nil {
		return empty, dborderowner.ErrDenied
	}
	return current, nil
}

func (p databaseQualificationCaptureEnrollment) openServerMetadata(audit *cnpgAuditCutAuthority, caller AssignmentDatabaseQualificationPeer) (
	AssignmentDatabaseQualificationReadConfig, error,
) {
	var empty AssignmentDatabaseQualificationReadConfig
	cnpg, err := LoadAssignmentDatabaseCNPG(p.CNPGFile)
	if err != nil {
		return empty, err
	}
	epoch := audit.epoch
	if cnpg.file.Kubernetes.ServerCA == nil || cnpg.file.Kubernetes.Origin != epoch.APIServer.Origin ||
		cnpg.serverPin != epoch.APIServer.SPKISHA256 || cnpg.file.Kubernetes.NamespaceUID != epoch.Namespace.NamespaceUID ||
		cnpg.file.WebhookName != audit.webhookName {
		return empty, dborderowner.ErrDenied
	}
	if err := p.bindLocalServerMetadata(cnpg); err != nil {
		return empty, err
	}
	return p.readConfig(cnpg, epoch.Namespace.Scope.InstallationID, epoch.Namespace.ClusterID, caller)
}

func (p databaseQualificationCaptureEnrollment) bindLocalServerMetadata(cnpg *AssignmentDatabaseCNPG) error {
	if !p.ServerMetadata {
		return nil
	}
	if cnpg == nil || cnpg.file.Kubernetes.ServerCA == nil || cnpg.serverCertificate != nil {
		return dborderowner.ErrInvalid
	}
	credential := effectTokenFile(p.DryRunTokenFile, true)
	cnpg.serverCertificate = func(ctx context.Context, query dborderbridge.CNPGServerCertificateQuery) (dbordereffect.CNPGMaterialRevision, error) {
		var revision dbordereffect.CNPGMaterialRevision
		profile, err := cnpg.qualificationReader(query.Namespace)
		if err != nil {
			return revision, err
		}
		defer profile.CloseIdleConnections()
		if p.materialGrants == nil {
			return profile.ReadServerSecretMetadata(ctx, query, credential)
		}
		err = p.materialGrants.readWithGrant(ctx, cnpgMaterialGrantIntent{order: query.Order, namespace: query.Namespace,
			purpose: cnpgMaterialTLSGrant, migration: cnpg.file.Migration != nil}, func(ctx context.Context) error {
			var err error
			revision, err = profile.ReadServerSecretMetadata(ctx, query, credential)
			return err
		})
		if err != nil {
			return dbordereffect.CNPGMaterialRevision{}, err
		}
		return revision, nil
	}
	return p.bindLocalMigrationMetadata(cnpg)
}

func (c *AssignmentDatabaseCNPG) bindRemoteCertificateMetadata(transport ownerhttp.Config) error {
	server, err := newAssignmentCNPGServerMetadataClient(transport)
	if err != nil {
		return err
	}
	c.serverCertificate = server
	if c.file.Migration != nil {
		c.migrationMetadata, err = newAssignmentCNPGMigrationMetadataClient(transport)
	}
	return err
}
