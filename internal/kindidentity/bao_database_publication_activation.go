// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	BaoDatabasePublicationActivationPath  = "/internal/iori/v1/database-publication-activate"
	BaoDatabasePublicationActivationLimit = 16 << 10
)

type BaoDatabasePublicationActivationRequest struct {
	Version int                           `json:"version"`
	Nonce   string                        `json:"nonce"`
	Receipt BaoDatabasePublicationReceipt `json:"receipt"`
}

type BaoDatabasePublicationActivationResponse struct {
	Version         int              `json:"version"`
	Nonce           string           `json:"nonce"`
	Key             dborderowner.Key `json:"key"`
	SourceDigest    string           `json:"sourceDigest"`
	WriterSessionID string           `json:"writerSessionId"`
}

func DecodeBaoDatabasePublicationActivationPacket[T BaoDatabasePublicationActivationRequest | BaoDatabasePublicationActivationResponse](raw []byte, into *T) bool {
	return decodeBaoDatabaseControllerPacket(raw, into)
}

// NewBaoDatabasePublicationActivationClient submits the owner-only receipt
// while the observation that produced it is still valid.
func NewBaoDatabasePublicationActivationClient(scope dborderowner.Scope, transport ownerhttp.Config,
) (func(context.Context, BaoDatabasePublicationReceipt) error, error) {
	if !dborderbridge.ValidNativePublicationScope(scope) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newBaoDatabaseControllerDirectoryClient(transport, BaoDatabasePublicationActivationPath, BaoDatabasePublicationActivationLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, receipt BaoDatabasePublicationReceipt) error {
		if ctx == nil || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		if receipt.Key.Scope != scope || receipt.Assignment.Scope != scope || receipt.Data.Pin.Scope != scope ||
			receipt.Metadata.Enrollment.Enrollment.Read.Scope != scope {
			return dborderowner.ErrDenied
		}
		fact, now := receipt.Assignment, time.Now()
		if !databaseidentity.ValidRequestID(receipt.Key.RequestID) || !workloaddelivery.ValidMaterialDigest(receipt.SourceDigest) ||
			!jwsv1.ValidJTI(fact.WriterSessionID) || !jwsv1.ValidJTI(fact.EnrollmentGeneration) || fact.ObservedAt.IsZero() ||
			!fact.valid(scope, receipt.Metadata.Generation, fact.ObservedAt, now) ||
			fact.ValidUntil.Sub(fact.ObservedAt) > dborderowner.DatabaseProviderProbeLifetime {
			return dborderowner.ErrInvalid
		}
		ctx, cancel := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(now.Add(timeout), fact.ValidUntil))
		defer cancel()
		nonce, err := uuid.NewRandom()
		if err != nil {
			return dborderowner.ErrUnavailable
		}
		request := BaoDatabasePublicationActivationRequest{Version: 1, Nonce: nonce.String(), Receipt: receipt}
		var reply BaoDatabasePublicationActivationResponse
		expected := BaoDatabasePublicationActivationResponse{Version: request.Version, Nonce: request.Nonce, Key: receipt.Key,
			SourceDigest: receipt.SourceDigest, WriterSessionID: fact.WriterSessionID}
		if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err != nil || reply != expected {
			return dborderowner.ErrUnavailable
		}
		return nil
	}, nil
}
