// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const AssignmentCNPGMigrationPreviewPath = "/internal/iori/v1/cnpg-migration-preview"

type cnpgMigrationPreviewRequest struct {
	Version           int                 `json:"version"`
	Challenge         string              `json:"challenge"`
	Subject           string              `json:"subject"`
	Basis             dborderstatus.Basis `json:"basis"`
	RegisteredVersion string              `json:"registeredVersion"`
}

type cnpgMigrationPreviewReply struct {
	Request cnpgMigrationPreviewRequest                      `json:"request"`
	Fact    dborderbridge.NativeMigrationDatabaseObservation `json:"fact"`
}

func (q cnpgMigrationPreviewRequest) valid(installation string) bool {
	basis := dborderstatus.OwnerStatusRequest{Version: dborderstatus.OwnerStatusVersion, Nonce: q.Challenge, Basis: q.Basis}
	return q.Version == 1 && basis.Valid(installation) && validMigrationDatabaseSubjectVersion(q.Subject, q.RegisteredVersion)
}

func (q cnpgMigrationPreviewRequest) accepts(fact dborderbridge.NativeMigrationDatabaseObservation, started, now time.Time) bool {
	scope := dborderowner.Scope{InstallationID: q.Basis.InstallationID, Address: q.Basis.Address}
	key := dborderowner.Key{Scope: scope, RequestID: q.Basis.RequestID}
	result := fact.Database
	return result.Order.Key == key && validCNPGQualificationOrder(scope.InstallationID, result.Order) &&
		result.Namespace.Scope == scope && result.SourceID == q.Basis.SourceID && result.RegisteredVersion == q.RegisteredVersion &&
		currentMigrationPrimary(fact, started, now)
}

// NewAssignmentCNPGMigrationPreviewClient reads the live database proof from
// an API-only route. The controller derives the accepted order from the
// current assignment and WAL, using the native Kaname registration Version.
func NewAssignmentCNPGMigrationPreviewClient(installation string, transport ownerhttp.Config) (dborderbridge.ReadNativeMigrationDatabase, error) {
	client, err := newCNPGMigrationDatabaseTransport(installation, transport, AssignmentCNPGMigrationPreviewPath)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, subject string, basis dborderstatus.Basis, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		var empty dborderbridge.NativeMigrationDatabaseObservation
		started := time.Now()
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		request := cnpgMigrationPreviewRequest{Version: 1, Challenge: challenge.String(), Subject: subject,
			Basis: basis, RegisteredVersion: version}
		if !request.valid(installation) {
			return empty, dborderowner.ErrDenied
		}
		raw, err := postQualification(ctx, client, request)
		if err != nil {
			return empty, err
		}
		var reply cnpgMigrationPreviewReply
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Request != request || !request.accepts(reply.Fact, started, time.Now()) {
			return empty, dborderowner.ErrDenied
		}
		return reply.Fact, nil
	}, nil
}

func cnpgMigrationPreviewHandler(installation string, caller AssignmentDatabaseQualificationPeer, read dborderbridge.ReadNativeMigrationDatabase) http.Handler {
	slots := make(chan struct{}, 4)
	return qualificationOwnerHandler(AssignmentCNPGMigrationPreviewPath, migrationDatabasePacketLimit, dborderowner.DatabaseProviderProbeLifetime,
		caller, func(ctx context.Context, raw []byte) ([]byte, error) {
			started := time.Now()
			var request cnpgMigrationPreviewRequest
			if !decodeDatabaseOwnerPacket(raw, &request) || !request.valid(installation) {
				return nil, dborderowner.ErrDenied
			}
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				return nil, dborderowner.ErrUnavailable
			}
			fact, err := read(ctx, request.Subject, request.Basis, request.RegisteredVersion)
			if errors.Is(err, dborderowner.ErrNotFound) {
				return nil, dborderowner.ErrDenied
			}
			if err != nil {
				return nil, err
			}
			if deadline, ok := ctx.Deadline(); ok && deadline.Before(fact.FreshUntil) {
				fact.FreshUntil = deadline.UTC()
			}
			if !request.accepts(fact, started, time.Now()) {
				return nil, dborderowner.ErrUnavailable
			}
			return json.Marshal(cnpgMigrationPreviewReply{Request: request, Fact: fact})
		})
}
