// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	BaoDatabaseInitialBindingPath  = "/internal/iori/v1/database-initial-binding-confirm"
	BaoDatabaseInitialBindingLimit = 4096
)

// BaoDatabaseInitialBindingRequest selects an order. The registered reader
// reconstructs the route, admission and workload identity independently.
type BaoDatabaseInitialBindingRequest struct {
	Version       int               `json:"version"`
	Nonce         string            `json:"nonce"`
	Key           dborderowner.Key  `json:"key"`
	Generation    string            `json:"generation"`
	ReceiptSHA256 [sha256.Size]byte `json:"receiptSha256"`
}

func (r BaoDatabaseInitialBindingRequest) Valid() bool {
	return r.Version == 1 && jwsv1.ValidJTI(r.Nonce) && jwsv1.ValidJTI(r.Generation) &&
		dborderbridge.ValidNativePublicationScope(r.Key.Scope) && databaseidentity.ValidRequestID(r.Key.RequestID) &&
		r.ReceiptSHA256 != ([sha256.Size]byte{})
}

type BaoDatabaseInitialBindingResponse struct {
	Request          BaoDatabaseInitialBindingRequest   `json:"request"`
	Confirmation     DatabaseInitialBindingConfirmation `json:"confirmation"`
	ServerSPKISHA256 [sha256.Size]byte                  `json:"serverSpkiSha256"`
}

func DecodeBaoDatabaseInitialBindingPacket[T BaoDatabaseInitialBindingRequest | BaoDatabaseInitialBindingResponse](raw []byte, into *T) bool {
	return len(raw) <= BaoDatabaseInitialBindingLimit && decodeBaoDatabaseControllerPacket(raw, into)
}

func (r BaoDatabaseInitialBindingResponse) Valid(request BaoDatabaseInitialBindingRequest, started, now time.Time) bool {
	fact := r.Confirmation
	return request.Valid() && request == r.Request && r.ServerSPKISHA256 != ([sha256.Size]byte{}) &&
		fact.Enrollment.OpenBao.Generation == request.Generation && fact.Enrollment.OpenBao.Valid() &&
		fact.valid(request.Key, started, now)
}

func (f DatabaseInitialBindingConfirmation) valid(key dborderowner.Key, started, now time.Time) bool {
	order, assignment := f.Enrollment.Order, f.Assignment
	return jwsv1.ValidJTI(f.WriterSessionID) && order.Key == key &&
		assignment.ValidEnrollment(key.Scope, f.Enrollment.OpenBao.Generation, started, now) &&
		assignment.WorkloadServiceAccountID != "" && assignment.WorkloadClientID != "" &&
		order.AssignmentGeneration > 0 && order.AssignmentGeneration <= assignment.AssignmentGeneration &&
		order.SpecRevision > 0 && order.SpecRevision <= assignment.AssignmentRevision &&
		!order.AcceptedAt.IsZero() && !order.AcceptedAt.After(now)
}

// NewBaoDatabaseInitialBindingClient binds a V2 order read to the verified
// report, pinned server and registry prefix of the installed platform.
func NewBaoDatabaseInitialBindingClient(receipt DatabaseEnrollmentReceipt, transport ownerhttp.Config,
	server [sha256.Size]byte, origin, prefix string,
) (DatabaseInitialBindingConfirmationSource, error) {
	digest, err := DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil || receipt.Version != DatabaseEnrollmentKubernetesVersion || server == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newBaoDatabaseControllerDirectoryClient(transport, BaoDatabaseInitialBindingPath, BaoDatabaseInitialBindingLimit)
	if err != nil {
		return nil, err
	}
	pin := databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID, MountAccessor: receipt.BindingAccessor}
	return func(ctx context.Context, key dborderowner.Key) (DatabaseInitialBindingConfirmation, error) {
		var none DatabaseInitialBindingConfirmation
		if ctx == nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		if key.Scope != receipt.Scope {
			return none, dborderowner.ErrDenied
		}
		started := time.Now()
		read, cancel := context.WithDeadline(ctx, started.Add(timeout))
		defer cancel()
		nonce, err := uuid.NewRandom()
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		request := BaoDatabaseInitialBindingRequest{Version: 1, Nonce: nonce.String(), Key: key,
			Generation: receipt.Generation, ReceiptSHA256: digest}
		if !request.Valid() {
			return none, dborderowner.ErrInvalid
		}
		var reply BaoDatabaseInitialBindingResponse
		if err := postBaoDatabaseControllerPacket(read, client, request, &reply); err != nil || !reply.Valid(request, started, time.Now()) {
			return none, dborderowner.ErrUnavailable
		}
		result := reply.Confirmation
		entry := result.Enrollment
		if reply.ServerSPKISHA256 != server || entry.OpenBao != pin || entry.Vault.Namespace != receipt.Namespace ||
			entry.Vault.KVMount != receipt.BindingMount {
			return none, dborderowner.ErrDenied
		}
		if _, err := planDatabaseInitialBinding(origin, prefix, entry); err != nil {
			return none, dborderowner.ErrDenied
		}
		deadline, _ := read.Deadline()
		result.Assignment.ValidUntil = earlierDatabaseEnrollmentDeadline(result.Assignment.ValidUntil, deadline).UTC()
		if checkDatabaseEnrollmentDeadline(read, result.Assignment.ValidUntil) != nil {
			return none, dborderowner.ErrUnavailable
		}
		return result, nil
	}, nil
}
