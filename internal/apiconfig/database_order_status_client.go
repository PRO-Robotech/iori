// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// Reuse the established API database reader credential. The additional
// profile selects only the existing controller listener and its server pins.
type databaseOrderStatusConfig struct {
	Origin         string   `json:"origin"`
	PeerURI        string   `json:"peerUri"`
	PeerSPKISHA256 string   `json:"peerSpkiSha256"`
	CAFile         string   `json:"caFile"`
	Timeout        Duration `json:"timeout"`
}

func (c databaseOrderStatusConfig) load(installation string, databases ReferenceCatalog) (dborderstatus.Reader, error) {
	if databases.EmptyCatalog || databases.Owner == nil || c.Timeout.Value() <= 0 ||
		c.Timeout.Value() > dborderowner.DatabaseProviderProbeLifetime {
		return nil, ownerhttp.ErrInvalidConfig
	}
	pin, err := databaseDirectoryPeerFingerprint(c.PeerURI, c.PeerSPKISHA256)
	if err != nil {
		return nil, ownerhttp.ErrInvalidConfig
	}
	identity := databases.Owner.TLS
	cert, err := loadKeyPair(identity.CertificateFile, identity.KeyFile)
	if err != nil {
		return nil, err
	}
	if cert.Leaf == nil || len(cert.Leaf.URIs) != 1 || cert.Leaf.URIs[0] == nil ||
		!ownerhttp.ValidPeerURI(cert.Leaf.URIs[0].String()) || !ownerhttp.MatchesPeerURI(cert.Leaf, cert.Leaf.URIs[0].String()) ||
		ownerhttp.MatchesPeerURI(cert.Leaf, c.PeerURI) || sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo) == pin {
		return nil, ownerhttp.ErrInvalidConfig
	}
	roots, err := LoadRoots(c.CAFile)
	if err != nil {
		return nil, err
	}
	return newDatabaseOrderStatusClient(installation, ownerhttp.Config{
		Origin: c.Origin, PeerURI: c.PeerURI, PeerSPKISHA256: pin, ClientCertificate: cert,
		RootCAs: roots, Timeout: c.Timeout.Value(),
	})
}

func newDatabaseOrderStatusClient(installation string, transport ownerhttp.Config) (dborderstatus.Reader, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) {
		return nil, ownerhttp.ErrInvalidConfig
	}
	transport.Path = dborderstatus.OwnerStatusPath
	transport.RequestLimit, transport.ResponseLimit = dborderstatus.OwnerStatusLimit, dborderstatus.OwnerStatusLimit
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, basis dborderstatus.Basis) (dborderstatus.Observation, error) {
		var none dborderstatus.Observation
		if ctx == nil || ctx.Err() != nil {
			return none, ownerhttp.ErrUnavailable
		}
		nonce, err := uuid.NewRandom()
		if err != nil {
			return none, ownerhttp.ErrUnavailable
		}
		request := dborderstatus.OwnerStatusRequest{Version: dborderstatus.OwnerStatusVersion, Nonce: nonce.String(), Basis: basis,
			IncludeCNPGMetrics: dborderstatus.CNPGMetricsRequested(ctx), IncludeCNPGLogs: dborderstatus.CNPGLogsRequested(ctx)}
		if !request.Valid(installation) {
			return none, ownerhttp.ErrInvalidRequest
		}
		body, err := json.Marshal(request)
		if err != nil {
			return none, ownerhttp.ErrInvalidRequest
		}
		started := time.Now()
		raw, err := client.Post(ctx, body)
		if err != nil {
			return none, err
		}
		var reply dborderstatus.OwnerStatusReply
		now := time.Now()
		if ctx.Err() != nil || !dborderstatus.DecodeOwnerStatusPacket(raw, &reply) || !reply.Valid(request) ||
			reply.Observation.ObservedAt.Before(started) || reply.EvaluatedAt.After(now) || !now.Before(reply.Observation.FreshUntil) {
			return none, ownerhttp.ErrInvalidResponse
		}
		for _, proof := range []*contract.Ownership{reply.Observation.CNPGMetrics, reply.Observation.CNPGLogs} {
			if proof != nil && proof.ObservedAt.Before(started) {
				return none, ownerhttp.ErrInvalidResponse
			}
		}
		return reply.Observation, nil
	}, nil
}
