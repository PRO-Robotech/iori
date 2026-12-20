// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const AssignmentCNPGMigrationLeaseReadbackPath = "/internal/iori/v1/cnpg-migration-lease-readback"

type cnpgMigrationLeaseReadbackRequest struct {
	Version   int                                     `json:"version"`
	Challenge string                                  `json:"challenge"`
	Lease     dbordereffect.CNPGMigrationLeaseRequest `json:"lease"`
}

type cnpgMigrationLeaseReadbackResponse struct {
	Challenge string                                 `json:"challenge"`
	Lease     dbordereffect.CNPGMigrationLeaseRecord `json:"lease"`
}

// NewAssignmentCNPGMigrationStageLeaseReader uses the separate read-only
// journal behind the installed stage listener to confirm one exact lease.
func NewAssignmentCNPGMigrationStageLeaseReader(transport ownerhttp.Config) (dbordereffect.ReadCNPGMigrationLease, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) ||
		(transport.Path != "" && transport.Path != AssignmentCNPGMigrationLeaseReadbackPath) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = AssignmentCNPGMigrationLeaseReadbackPath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = cnpgMigrationStagePacketLimit, cnpgMigrationStagePacketLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
		var empty dbordereffect.CNPGMigrationLeaseRecord
		if ctx == nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		if !lease.Valid() {
			return empty, dborderowner.ErrDenied
		}
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		req := cnpgMigrationLeaseReadbackRequest{Version: 1, Challenge: challenge.String(), Lease: lease}
		body, err := json.Marshal(req)
		if err != nil {
			return empty, dborderowner.ErrInvalid
		}
		raw, status, err := client.PostStatus(ctx, body)
		if status == http.StatusForbidden {
			return empty, dborderowner.ErrDenied
		}
		if err != nil || ctx.Err() != nil || status != http.StatusOK {
			return empty, dborderowner.ErrUnavailable
		}
		var reply cnpgMigrationLeaseReadbackResponse
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Challenge != req.Challenge ||
			!reply.Lease.Valid() || reply.Lease.Request != lease {
			return empty, dborderowner.ErrDenied
		}
		return reply.Lease, nil
	}, nil
}

func cnpgMigrationLeaseReadbackHandler(caller AssignmentDatabaseQualificationPeer, read dbordereffect.ReadCNPGMigrationLease) http.Handler {
	return qualificationOwnerHandler(AssignmentCNPGMigrationLeaseReadbackPath, cnpgMigrationStagePacketLimit,
		cnpgMigrationStageOperationTimeout, caller, func(ctx context.Context, raw []byte) ([]byte, error) {
			var req cnpgMigrationLeaseReadbackRequest
			if !decodeDatabaseOwnerPacket(raw, &req) || req.Version != 1 || !jwsv1.ValidJTI(req.Challenge) || !req.Lease.Valid() {
				return nil, dborderowner.ErrInvalid
			}
			record, err := read(ctx, req.Lease)
			if err != nil {
				return nil, err
			}
			if !record.Valid() || record.Request != req.Lease {
				return nil, dborderowner.ErrDenied
			}
			return json.Marshal(cnpgMigrationLeaseReadbackResponse{Challenge: req.Challenge, Lease: record})
		})
}
