// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const AssignmentCNPGMigrationStagePath = "/internal/iori/v1/cnpg-migration-stage"
const cnpgMigrationStagePacketLimit = 16 << 10

type cnpgMigrationStageRequest struct {
	Version   int                                   `json:"version"`
	Challenge string                                `json:"challenge"`
	Claim     dbordereffect.CNPGMigrationStageClaim `json:"claim"`
}

type cnpgMigrationStageResponse struct {
	Request   cnpgMigrationStageRequest `json:"request"`
	Token     string                    `json:"token"`
	ExpiresAt time.Time                 `json:"expiresAt"`
}

// NewAssignmentCNPGMigrationStageClient pins the installed platform controller
// and returns only the exact grant requested for this one leased action.
func NewAssignmentCNPGMigrationStageClient(transport ownerhttp.Config) (dbordereffect.IssueCNPGMigrationStageGrant, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) ||
		(transport.Path != "" && transport.Path != AssignmentCNPGMigrationStagePath) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = AssignmentCNPGMigrationStagePath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = cnpgMigrationStagePacketLimit, cnpgMigrationStagePacketLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	issue := func(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim) (dbordereffect.CNPGMigrationStageGrant, error) {
		var empty dbordereffect.CNPGMigrationStageGrant
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		req := cnpgMigrationStageRequest{Version: 1, Claim: claim, Challenge: challenge.String()}
		body, err := json.Marshal(req)
		if err != nil {
			return empty, dborderowner.ErrInvalid
		}
		raw, status, err := client.PostStatus(ctx, body)
		defer clear(raw)
		if status == http.StatusForbidden {
			return empty, dborderowner.ErrDenied
		}
		if err != nil || ctx.Err() != nil || status != http.StatusOK {
			return empty, dborderowner.ErrUnavailable
		}
		var reply cnpgMigrationStageResponse
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Request != req ||
			reply.Token == "" || !time.Now().Before(reply.ExpiresAt) {
			return empty, dborderowner.ErrDenied
		}
		return dbordereffect.CNPGMigrationStageGrant{Claim: claim, Token: reply.Token, ExpiresAt: reply.ExpiresAt}, nil
	}
	return issue, nil
}

// NewAssignmentCNPGMigrationStageHandler attaches to the installed private
// platform controller listener. The caller is the enrolled migration broker.
func NewAssignmentCNPGMigrationStageHandler(caller AssignmentDatabaseQualificationPeer,
	issue dbordereffect.IssueCNPGMigrationStageGrant,
) (http.Handler, error) {
	pin := caller.SPKISHA256
	if pin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(caller.URI) || issue == nil {
		return nil, dborderowner.ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL == nil || r.RequestURI != AssignmentCNPGMigrationStagePath || r.URL.RequestURI() != r.RequestURI {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
			!databaseOwnerPeerIdentity(caller.URI, pin, r.TLS) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Body == nil || r.ContentLength <= 0 || r.ContentLength > cnpgMigrationStagePacketLimit ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, cnpgMigrationStagePacketLimit))
		defer clear(raw)
		var request cnpgMigrationStageRequest
		if err != nil || !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || !jwsv1.ValidJTI(request.Challenge) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, _, err := dbordereffect.CNPGMigrationStagePolicy(request.Claim); err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		grant, err := issue(r.Context(), request.Claim)
		if errors.Is(err, dborderowner.ErrDenied) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil || grant.Claim != request.Claim || r.Context().Err() != nil ||
			grant.Token == "" || !time.Now().Before(grant.ExpiresAt) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		encoded, err := json.Marshal(cnpgMigrationStageResponse{Request: request, Token: grant.Token, ExpiresAt: grant.ExpiresAt})
		defer clear(encoded)
		if err != nil || len(encoded) > cnpgMigrationStagePacketLimit {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	}), nil
}
