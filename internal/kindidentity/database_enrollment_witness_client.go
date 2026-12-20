// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	DatabaseWriterDirectoryAudience      = "iori://kind/database-writer-evidence"
	DatabaseWriterDirectoryClientURI     = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"
	DatabaseEnrollmentWitnessPath        = "/internal/iori/v1/database-enrollment-witness"
	DatabaseEnrollmentWitnessPacketLimit = 8192
)

type DatabaseEnrollmentWitnessRequest struct {
	Version    int                `json:"version"`
	Audience   string             `json:"audience"`
	Nonce      string             `json:"nonce"`
	Scope      dborderowner.Scope `json:"scope"`
	Generation string             `json:"generation"`
}

func (r DatabaseEnrollmentWitnessRequest) Valid() bool {
	return r.Version == 1 && r.Audience == DatabaseWriterDirectoryAudience && jwsv1.ValidJTI(r.Nonce) &&
		dborderbridge.ValidNativePublicationScope(r.Scope) && jwsv1.ValidJTI(r.Generation)
}

type DatabaseEnrollmentWitnessResponse struct {
	Request DatabaseEnrollmentWitnessRequest  `json:"request"`
	Witness BaoDatabaseFoundationAuditWitness `json:"witness"`
}

func (r DatabaseEnrollmentWitnessResponse) Valid(request DatabaseEnrollmentWitnessRequest, now time.Time) bool {
	w := r.Witness
	return r.Request == request && request.Valid() && w.Available && jwsv1.ValidJTI(w.ReportNonce) &&
		w.ReceiptSHA256 != ([sha256.Size]byte{}) && w.OpenBaoServerSPKISHA256 != ([sha256.Size]byte{}) &&
		!now.Before(w.ObservedAt) && now.Before(w.ValidUntil())
}

func DecodeDatabaseEnrollmentWitnessPacket[T DatabaseEnrollmentWitnessRequest | DatabaseEnrollmentWitnessResponse](
	raw []byte, into *T,
) bool {
	return len(raw) <= DatabaseEnrollmentWitnessPacketLimit && decodeBaoDatabaseControllerPacket(raw, into)
}

// DatabaseEnrollmentWitnessReadback retrieves a candidate for independent
// provider verification by the scoped writer.
type DatabaseEnrollmentWitnessReadback func(context.Context, dborderowner.Scope, string) (BaoDatabaseFoundationAuditWitness, error)

func NewDatabaseEnrollmentWitnessClient(installation string, transport ownerhttp.Config) (DatabaseEnrollmentWitnessReadback, error) {
	if !jwsv1.ValidID(installation) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newInstalledDatabaseDirectoryClient(
		transport, DatabaseWriterDirectoryClientURI, DatabaseEnrollmentWitnessPath, DatabaseEnrollmentWitnessPacketLimit,
	)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, scope dborderowner.Scope, generation string) (BaoDatabaseFoundationAuditWitness, error) {
		var none BaoDatabaseFoundationAuditWitness
		if ctx == nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		if scope.InstallationID != installation {
			return none, dborderowner.ErrDenied
		}
		nonce, err := uuid.NewRandom()
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		request := DatabaseEnrollmentWitnessRequest{Version: 1, Audience: DatabaseWriterDirectoryAudience,
			Nonce: nonce.String(), Scope: scope, Generation: generation}
		if !request.Valid() {
			return none, dborderowner.ErrInvalid
		}
		ctx, stop := context.WithTimeout(ctx, timeout)
		defer stop()
		var reply DatabaseEnrollmentWitnessResponse
		if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err != nil || !reply.Valid(request, time.Now()) {
			return none, dborderowner.ErrUnavailable
		}
		return reply.Witness, nil
	}, nil
}
