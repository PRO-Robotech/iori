// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	BaoDatabasePublicationActivationPath  = "/internal/iori/v1/database-publication-activate"
	DatabasePublicationActivationPullPath = "/internal/iori/v1/database-publication-activation-pull"
	DatabasePublicationActivationDonePath = "/internal/iori/v1/database-publication-activation-complete"
	BaoDatabasePublicationActivationLimit = store.DatabasePublicationActivationLimit + 1024
)

var ErrBaoDatabasePublicationActivationPending = errors.New("OpenBao database publication activation pending")

type BaoDatabasePublicationActivationRequest struct {
	Version int                           `json:"version"`
	Nonce   string                        `json:"nonce"`
	Receipt BaoDatabasePublicationReceipt `json:"receipt"`
}

type BaoDatabasePublicationActivationResponse struct {
	Version         int               `json:"version"`
	Nonce           string            `json:"nonce"`
	Key             dborderowner.Key  `json:"key"`
	SourceDigest    string            `json:"sourceDigest"`
	WriterSessionID string            `json:"writerSessionId"`
	ReceiptSHA256   [sha256.Size]byte `json:"receiptSha256"`
	Completed       bool              `json:"completed"`
}

type DatabasePublicationActivationPullRequest struct {
	Version         int                `json:"version"`
	Audience        string             `json:"audience"`
	Nonce           string             `json:"nonce"`
	Scope           dborderowner.Scope `json:"scope"`
	WriterSessionID string             `json:"writerSessionId"`
}

type DatabasePublicationActivationPullResponse struct {
	Request DatabasePublicationActivationPullRequest `json:"request"`
	Receipt *BaoDatabasePublicationReceipt           `json:"receipt,omitempty"`
}

func (r DatabasePublicationActivationPullRequest) Valid() bool {
	return r.Version == 1 && r.Audience == DatabaseWriterDirectoryAudience && jwsv1.ValidJTI(r.Nonce) &&
		dborderbridge.ValidNativePublicationScope(r.Scope) && jwsv1.ValidJTI(r.WriterSessionID)
}

func DecodeBaoDatabasePublicationActivationPacket[T BaoDatabasePublicationActivationRequest | DatabasePublicationActivationPullRequest | BaoDatabasePublicationReceipt](raw []byte, into *T) bool {
	return len(raw) <= BaoDatabasePublicationActivationLimit && decodeBaoDatabaseControllerPacket(raw, into)
}

func (r BaoDatabasePublicationReceipt) ValidActivation(now time.Time) bool {
	scope, fact, pin := r.Key.Scope, r.Assignment, r.Data.Pin
	data := pin.Enrollment
	return dborderbridge.ValidNativePublicationScope(scope) && databaseidentity.ValidRequestID(r.Key.RequestID) &&
		workloaddelivery.ValidMaterialDigest(r.SourceDigest) && jwsv1.ValidJTI(fact.WriterSessionID) &&
		jwsv1.ValidJTI(fact.EnrollmentGeneration) && ids.IsValid(fact.WorkloadServiceAccountID, "sva") && ids.IsValid(fact.WorkloadClientID, "soc") &&
		!fact.ObservedAt.IsZero() && fact.valid(scope, fact.EnrollmentGeneration, fact.ObservedAt, now) &&
		fact.ValidUntil.Sub(fact.ObservedAt) <= dborderowner.DatabaseProviderProbeLifetime &&
		data.Enrollment.Generation == fact.EnrollmentGeneration && dborderowner.ValidateOpenBaoPublicationPins(r.Key, r.Metadata, r.Data) == nil
}

func (r BaoDatabasePublicationReceipt) MatchesActivationAssignment(current DatabaseEnrollmentConfirmation, now time.Time) bool {
	wanted := r.Assignment
	if !r.ValidActivation(now) || current.WriterSessionID != "" || !current.valid(wanted.Scope, wanted.EnrollmentGeneration, current.ObservedAt, now) {
		return false
	}
	current.ObservedAt, current.ValidUntil, current.WriterSessionID = wanted.ObservedAt, wanted.ValidUntil, wanted.WriterSessionID
	return current == wanted
}

func (r BaoDatabasePublicationActivationRequest) Valid(now time.Time) bool {
	return r.Version == 1 && jwsv1.ValidJTI(r.Nonce) && r.Receipt.ValidActivation(now)
}

func (r BaoDatabasePublicationActivationRequest) Response(payload []byte, completed bool) BaoDatabasePublicationActivationResponse {
	return BaoDatabasePublicationActivationResponse{Version: r.Version, Nonce: r.Nonce, Key: r.Receipt.Key,
		SourceDigest: r.Receipt.SourceDigest, WriterSessionID: r.Receipt.Assignment.WriterSessionID,
		ReceiptSHA256: sha256.Sum256(payload), Completed: completed}
}

// NewBaoDatabasePublicationActivationClient submits the owner-only receipt
// while the observation that produced it is still valid.
func NewBaoDatabasePublicationActivationClient(scope dborderowner.Scope, transport ownerhttp.Config,
) (func(context.Context, BaoDatabasePublicationReceipt) error, error) {
	if !dborderbridge.ValidNativePublicationScope(scope) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newDatabaseEnrollmentDirectoryClient(transport, BaoDatabasePublicationActivationPath, BaoDatabasePublicationActivationLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, receipt BaoDatabasePublicationReceipt) error {
		if ctx == nil || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		if receipt.Key.Scope != scope {
			return dborderowner.ErrDenied
		}
		fact, now := receipt.Assignment, time.Now()
		if !receipt.ValidActivation(now) {
			return dborderowner.ErrInvalid
		}
		ctx, cancel := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(now.Add(timeout), fact.ValidUntil))
		defer cancel()
		nonce, err := uuid.NewRandom()
		if err != nil {
			return dborderowner.ErrUnavailable
		}
		request := BaoDatabasePublicationActivationRequest{Version: 1, Nonce: nonce.String(), Receipt: receipt}
		payload, err := json.Marshal(receipt)
		if err != nil || len(payload) > store.DatabasePublicationActivationLimit {
			return dborderowner.ErrInvalid
		}
		pending := false
		for ctx.Err() == nil {
			var reply BaoDatabasePublicationActivationResponse
			if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err == nil {
				if reply != request.Response(payload, reply.Completed) {
					return dborderowner.ErrDenied
				}
				if reply.Completed {
					return nil
				}
				pending = true
			}
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
		if pending {
			return ErrBaoDatabasePublicationActivationPending
		}
		return dborderowner.ErrUnavailable
	}, nil
}

type DatabasePublicationActivationPull func(context.Context, dborderowner.Scope, string) (*BaoDatabasePublicationReceipt, error)
type DatabasePublicationActivationComplete func(context.Context, BaoDatabasePublicationReceipt) error

func NewDatabasePublicationActivationWriter(installation string, transport ownerhttp.Config) (DatabasePublicationActivationPull, DatabasePublicationActivationComplete, error) {
	if !jwsv1.ValidID(installation) {
		return nil, nil, dborderowner.ErrInvalid
	}
	pull, timeout, err := newInstalledDatabaseDirectoryClient(transport, DatabaseWriterDirectoryClientURI,
		DatabasePublicationActivationPullPath, BaoDatabasePublicationActivationLimit)
	if err != nil {
		return nil, nil, err
	}
	complete, _, err := newInstalledDatabaseDirectoryClient(transport, DatabaseWriterDirectoryClientURI,
		DatabasePublicationActivationDonePath, BaoDatabasePublicationActivationLimit)
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context, scope dborderowner.Scope, writerSessionID string) (*BaoDatabasePublicationReceipt, error) {
			if ctx == nil || ctx.Err() != nil || scope.InstallationID != installation {
				return nil, dborderowner.ErrDenied
			}
			nonce, err := uuid.NewRandom()
			if err != nil {
				return nil, dborderowner.ErrUnavailable
			}
			request := DatabasePublicationActivationPullRequest{Version: 1, Audience: DatabaseWriterDirectoryAudience, Nonce: nonce.String(),
				Scope: scope, WriterSessionID: writerSessionID}
			if !request.Valid() {
				return nil, dborderowner.ErrInvalid
			}
			ctx, stop := context.WithTimeout(ctx, timeout)
			defer stop()
			var reply DatabasePublicationActivationPullResponse
			if err := postBaoDatabaseControllerPacket(ctx, pull, request, &reply); err != nil || reply.Request != request {
				return nil, dborderowner.ErrUnavailable
			}
			if r := reply.Receipt; r != nil && (!r.ValidActivation(time.Now()) || r.Key.Scope != scope || r.Assignment.WriterSessionID != writerSessionID) {
				return nil, dborderowner.ErrDenied
			}
			return reply.Receipt, nil
		}, func(ctx context.Context, receipt BaoDatabasePublicationReceipt) error {
			if ctx == nil || ctx.Err() != nil || receipt.Key.Scope.InstallationID != installation || !receipt.ValidActivation(time.Now()) {
				return dborderowner.ErrDenied
			}
			ctx, stop := context.WithDeadline(ctx, receipt.Assignment.ValidUntil)
			defer stop()
			nonce, err := uuid.NewRandom()
			if err != nil {
				return dborderowner.ErrUnavailable
			}
			request := BaoDatabasePublicationActivationRequest{Version: 1, Nonce: nonce.String(), Receipt: receipt}
			payload, err := json.Marshal(receipt)
			if err != nil || len(payload) > store.DatabasePublicationActivationLimit {
				return dborderowner.ErrInvalid
			}
			var reply BaoDatabasePublicationActivationResponse
			if err := postBaoDatabaseControllerPacket(ctx, complete, request, &reply); err != nil || reply != request.Response(payload, true) {
				return dborderowner.ErrUnavailable
			}
			return nil
		}, nil
}
