// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	DatabasePublicationReadClaimPath = "/internal/iori/v1/database-publication-read-claim"
	DatabasePublicationReadDonePath  = "/internal/iori/v1/database-publication-read-complete"
	DatabasePublicationCurrentPath   = "/internal/iori/v1/database-current-publication-confirm"
	DatabasePublicationReadLimit     = 8192
)

// DatabasePublicationReadRequest always calls for an observation taken after
// StartedAt. A retry carries the same nonce, selectors and absolute deadline.
type DatabasePublicationReadRequest struct {
	Version       int                            `json:"version"`
	Nonce         string                         `json:"nonce"`
	Kind          string                         `json:"kind"`
	Key           dborderowner.Key               `json:"key"`
	DecisionID    string                         `json:"decisionId,omitempty"`
	Generation    string                         `json:"generation,omitempty"`
	ReceiptSHA256 [sha256.Size]byte              `json:"receiptSha256,omitzero"`
	Migration     *DatabaseMigrationReadSelector `json:"migration,omitempty"`
	StartedAt     time.Time                      `json:"startedAt"`
	Deadline      time.Time                      `json:"deadline"`
}

func (r DatabasePublicationReadRequest) Valid(now time.Time) bool {
	if r.Version != 1 || !jwsv1.ValidJTI(r.Nonce) || !dborderbridge.ValidNativePublicationScope(r.Key.Scope) ||
		!databaseidentity.ValidRequestID(r.Key.RequestID) || r.StartedAt.IsZero() || r.StartedAt.After(now) ||
		!now.Before(r.Deadline) || r.Deadline.Sub(r.StartedAt) > dborderowner.DatabaseProviderProbeLifetime {
		return false
	}
	if r.Kind == "publication" {
		return r.Migration == nil && r.Generation == "" && r.ReceiptSHA256 == ([sha256.Size]byte{}) && r.Publication().Valid()
	}
	if r.Kind == "migration" {
		return r.Migration != nil && r.Generation == "" && r.ReceiptSHA256 == ([sha256.Size]byte{}) && r.Migration.valid(r, now)
	}
	return r.Migration == nil && r.Initial().Valid() && ((r.Kind == "initial" && r.DecisionID == "") ||
		(r.Kind == "current" && jwsv1.ValidJTI(r.DecisionID)))
}

func (r DatabasePublicationReadRequest) Initial() BaoDatabaseInitialBindingRequest {
	return BaoDatabaseInitialBindingRequest{Version: r.Version, Nonce: r.Nonce, Key: r.Key, Generation: r.Generation, ReceiptSHA256: r.ReceiptSHA256}
}

func (r DatabasePublicationReadRequest) Publication() dborderbridge.NativePublicationConfirmationRequest {
	return dborderbridge.NativePublicationConfirmationRequest{Version: r.Version, Nonce: r.Nonce, Key: r.Key, DecisionID: r.DecisionID}
}

type DatabasePublicationReadResult struct {
	WriterSessionID string                                               `json:"writerSessionId"`
	Initial         *BaoDatabaseInitialBindingResponse                   `json:"initial,omitempty"`
	Publication     *dborderbridge.NativePublicationConfirmationResponse `json:"publication,omitempty"`
	Migration       *DatabaseMigrationReadObservation                    `json:"migration,omitempty"`
}

// A result with neither observation records a failed attempt. It carries no
// authority and lets the OpenBao caller proceed to its ordinary retry.
func (r DatabasePublicationReadResult) Confirmation(q DatabasePublicationReadRequest, now time.Time) (DatabaseEnrollmentConfirmation, bool) {
	if !q.Valid(now) || !jwsv1.ValidJTI(r.WriterSessionID) || (r.Initial != nil && r.Publication != nil) {
		return DatabaseEnrollmentConfirmation{}, false
	}
	if q.Kind == "migration" {
		if r.Initial != nil || r.Publication != nil {
			return DatabaseEnrollmentConfirmation{}, false
		}
		if r.Migration == nil {
			return DatabaseEnrollmentConfirmation{}, true
		}
		return r.Migration.confirm(q, now)
	}
	if r.Migration != nil {
		return DatabaseEnrollmentConfirmation{}, false
	}
	if r.Initial != nil {
		fact := r.Initial.Confirmation
		if q.Kind == "publication" || r.WriterSessionID != fact.WriterSessionID || !r.Initial.Valid(q.Initial(), q.StartedAt, now) ||
			(q.DecisionID != "" && q.DecisionID != fact.Enrollment.Order.DecisionID) || fact.Assignment.ValidUntil.After(q.Deadline) {
			return DatabaseEnrollmentConfirmation{}, false
		}
		return fact.Assignment, true
	}
	if r.Publication != nil {
		if q.Kind == "initial" || r.WriterSessionID != r.Publication.WriterSessionID ||
			!r.Publication.Valid(q.Publication(), q.StartedAt, now) || r.Publication.Observation.ValidUntil.After(q.Deadline) {
			return DatabaseEnrollmentConfirmation{}, false
		}
		fact, err := ConfirmObservedBaoDatabasePublication(q.Key, r.WriterSessionID, r.Publication.Observation, q.StartedAt)
		fact.Assignment.WriterSessionID = ""
		return fact.Assignment, err == nil
	}
	return DatabaseEnrollmentConfirmation{}, true
}

type DatabasePublicationReadResponse struct {
	Request DatabasePublicationReadRequest `json:"request"`
	Result  *DatabasePublicationReadResult `json:"result,omitempty"`
}

type DatabasePublicationReadClaimRequest struct {
	Version         int                `json:"version"`
	Audience        string             `json:"audience"`
	Nonce           string             `json:"nonce"`
	Scope           dborderowner.Scope `json:"scope"`
	WriterSessionID string             `json:"writerSessionId"`
}

func (r DatabasePublicationReadClaimRequest) Valid() bool {
	return r.Version == 1 && r.Audience == DatabaseWriterDirectoryAudience && jwsv1.ValidJTI(r.Nonce) &&
		dborderbridge.ValidNativePublicationScope(r.Scope) && jwsv1.ValidJTI(r.WriterSessionID)
}

type DatabasePublicationReadClaim struct {
	Request    DatabasePublicationReadRequest `json:"request"`
	Assignment DatabaseEnrollmentConfirmation `json:"assignment"`
}

func (c DatabasePublicationReadClaim) Valid(now time.Time) bool {
	q, f := c.Request, c.Assignment
	return q.Valid(now) && f.WriterSessionID == "" && f.ValidEnrollment(q.Key.Scope, f.EnrollmentGeneration, q.StartedAt, now) &&
		!f.ValidUntil.After(q.Deadline) && (q.Generation == "" || q.Generation == f.EnrollmentGeneration)
}

type DatabasePublicationReadClaimResponse struct {
	Request DatabasePublicationReadClaimRequest `json:"request"`
	Claim   *DatabasePublicationReadClaim       `json:"claim,omitempty"`
}

type DatabasePublicationReadDoneRequest struct {
	Version int                            `json:"version"`
	Nonce   string                         `json:"nonce"`
	Request DatabasePublicationReadRequest `json:"request"`
	Result  DatabasePublicationReadResult  `json:"result"`
}

type DatabasePublicationReadDoneResponse struct {
	Nonce         string `json:"nonce"`
	IntentNonce   string `json:"intentNonce"`
	WriterSession string `json:"writerSessionId"`
}

func DecodeDatabasePublicationReadPacket[T DatabasePublicationReadRequest | DatabasePublicationReadClaimRequest |
	DatabasePublicationReadDoneRequest | DatabasePublicationReadResult](body []byte, out *T) bool {
	return len(body) <= DatabasePublicationReadLimit && decodeBaoDatabaseControllerPacket(body, out)
}

func awaitDatabasePublicationRead(ctx context.Context, client *ownerhttp.Client, timeout time.Duration,
	request DatabasePublicationReadRequest,
) (*DatabasePublicationReadResult, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	ctx, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	nonce, err := uuid.NewRandom()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	deadline, _ := ctx.Deadline()
	request.Version, request.Nonce, request.StartedAt, request.Deadline = 1, nonce.String(), time.Now().UTC(), deadline.UTC()
	if !request.Valid(time.Now()) {
		return nil, dborderowner.ErrInvalid
	}
	wire, err := json.Marshal(request)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return awaitDatabasePublicationReply(ctx, client, request, wire)
}

func awaitDatabasePublicationReply(ctx context.Context, client *ownerhttp.Client, request DatabasePublicationReadRequest, wire []byte) (*DatabasePublicationReadResult, error) {
	for ctx.Err() == nil {
		raw, status, err := client.PostStatus(ctx, wire)
		if err == nil && status == http.StatusOK {
			var reply DatabasePublicationReadResponse
			if !decodeBaoDatabaseControllerPacket(raw, &reply) || !reply.Request.matches(request) {
				return nil, dborderowner.ErrDenied
			}
			if reply.Result != nil {
				if _, valid := reply.Result.Confirmation(request, time.Now()); !valid {
					return nil, dborderowner.ErrUnavailable
				}
				return reply.Result, nil
			}
		} else if status >= http.StatusBadRequest && status != http.StatusServiceUnavailable {
			return nil, dborderowner.ErrDenied
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil, dborderowner.ErrUnavailable
}

type DatabasePublicationReadClaimSource func(context.Context, dborderowner.Scope, string) (*DatabasePublicationReadClaim, error)
type DatabasePublicationReadCompletion func(context.Context, DatabasePublicationReadRequest, DatabasePublicationReadResult) error

func NewDatabasePublicationReader(installation string, transport ownerhttp.Config) (DatabasePublicationReadClaimSource, DatabasePublicationReadCompletion, error) {
	if !jwsv1.ValidID(installation) {
		return nil, nil, dborderowner.ErrInvalid
	}
	claim, timeout, err := newInstalledDatabaseDirectoryClient(transport, DatabaseWriterDirectoryClientURI, DatabasePublicationReadClaimPath, DatabasePublicationReadLimit)
	if err != nil {
		return nil, nil, err
	}
	complete, _, err := newInstalledDatabaseDirectoryClient(transport, DatabaseWriterDirectoryClientURI, DatabasePublicationReadDonePath, DatabasePublicationReadLimit)
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context, scope dborderowner.Scope, holder string) (*DatabasePublicationReadClaim, error) {
			if ctx == nil || ctx.Err() != nil || scope.InstallationID != installation {
				return nil, dborderowner.ErrDenied
			}
			nonce, err := uuid.NewRandom()
			if err != nil {
				return nil, dborderowner.ErrUnavailable
			}
			req := DatabasePublicationReadClaimRequest{Version: 1, Audience: DatabaseWriterDirectoryAudience, Nonce: nonce.String(), Scope: scope, WriterSessionID: holder}
			if !req.Valid() {
				return nil, dborderowner.ErrInvalid
			}
			ctx, stop := context.WithTimeout(ctx, timeout)
			defer stop()
			var reply DatabasePublicationReadClaimResponse
			if err := postBaoDatabaseControllerPacket(ctx, claim, req, &reply); err != nil || reply.Request != req ||
				(reply.Claim != nil && (reply.Claim.Request.Key.Scope != scope || !reply.Claim.Valid(time.Now()))) {
				return nil, dborderowner.ErrUnavailable
			}
			return reply.Claim, nil
		}, func(ctx context.Context, q DatabasePublicationReadRequest, result DatabasePublicationReadResult) error {
			if ctx == nil || ctx.Err() != nil || q.Key.Scope.InstallationID != installation {
				return dborderowner.ErrDenied
			}
			if _, valid := result.Confirmation(q, time.Now()); !valid {
				return dborderowner.ErrInvalid
			}
			ctx, stop := context.WithDeadline(ctx, q.Deadline)
			defer stop()
			nonce, err := uuid.NewRandom()
			if err != nil {
				return dborderowner.ErrUnavailable
			}
			req := DatabasePublicationReadDoneRequest{Version: 1, Nonce: nonce.String(), Request: q, Result: result}
			expected := DatabasePublicationReadDoneResponse{Nonce: req.Nonce, IntentNonce: q.Nonce, WriterSession: result.WriterSessionID}
			var reply DatabasePublicationReadDoneResponse
			if err := postBaoDatabaseControllerPacket(ctx, complete, req, &reply); err != nil || reply != expected {
				return dborderowner.ErrUnavailable
			}
			return nil
		}, nil
}
