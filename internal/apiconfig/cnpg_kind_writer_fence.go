// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	cnpgKindWriterFenceAddress = ":11443"
	cnpgKindWriterFenceHost    = "iori-api-projection.prt-iori.svc.cluster.local"
	cnpgKindWriterFenceOrigin  = "https://" + cnpgKindWriterFenceHost + cnpgKindWriterFenceAddress
	cnpgKindWriterFenceServer  = "spiffe://iori-kind.local/owners/iori-api"
	cnpgKindWriterFenceLimit   = 16 << 10
	cnpgKindWriterFenceTimeout = 5 * time.Second
)

type cnpgKindWriterFenceQuery struct {
	Version int                                     `json:"version"`
	Query   dbordereffect.CNPGWriterGuardFenceQuery `json:"query"`
}

type cnpgKindWriterFenceResponse struct {
	Version     int                                           `json:"version"`
	Observation dbordereffect.CNPGWriterGuardFenceObservation `json:"observation"`
	Signature   []byte                                        `json:"signature"`
}

func newCNPGKindWriterFenceReader(endpoint AssignmentDatabaseQualificationEndpoint) (dbordereffect.ReadCNPGWriterGuardFence, error) {
	if endpoint.Owner.Origin != cnpgKindWriterFenceOrigin || endpoint.Owner.PeerURI != cnpgKindWriterFenceServer {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := endpoint.load(cnpgKindWriterFenceTimeout)
	if err != nil {
		return nil, err
	}
	if !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, qualificationCaptureTargetURI) {
		return nil, dborderowner.ErrDenied
	}
	transport.Path = dbordereffect.CNPGKindWriterFencePath
	transport.RequestLimit, transport.ResponseLimit = cnpgKindWriterFenceLimit, cnpgKindWriterFenceLimit
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	transport.ReadClientCertificate = currentAdmissionClientCertificate(endpoint.Owner.TLS)
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, query dbordereffect.CNPGWriterGuardFenceQuery) (dbordereffect.CNPGWriterGuardFenceObservation, []byte, error) {
		var empty dbordereffect.CNPGWriterGuardFenceObservation
		packet, err := json.Marshal(cnpgKindWriterFenceQuery{Version: 1, Query: query})
		if err != nil {
			return empty, nil, dborderowner.ErrInvalid
		}
		raw, err := client.Post(ctx, packet)
		if err != nil {
			return empty, nil, dborderowner.ErrUnavailable
		}
		var reply cnpgKindWriterFenceResponse
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Version != 1 || reply.Observation.Query != query ||
			len(reply.Signature) != ed25519.SignatureSize {
			return empty, nil, dborderowner.ErrDenied
		}
		return reply.Observation, reply.Signature, nil
	}, nil
}
