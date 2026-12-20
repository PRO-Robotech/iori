// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const BaoDatabaseInitialBindingPath = "/internal/iori/v1/database-initial-binding-confirm"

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

// NewBaoDatabaseInitialBindingClient binds a fresh pre-CAS observation to
// the projected receipt, server and registry path of the installed platform.
func NewBaoDatabaseInitialBindingClient(receipt DatabaseEnrollmentReceipt, transport ownerhttp.Config,
	server [sha256.Size]byte, origin, prefix string,
) (DatabaseInitialBindingConfirmationSource, error) {
	read, err := newBaoDatabaseInitialOrCurrentClient(receipt, transport, server, origin, prefix, "", BaoDatabaseInitialBindingPath)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, key dborderowner.Key) (DatabaseInitialBindingConfirmation, error) {
		initial, _, err := read(ctx, key)
		if err != nil {
			return DatabaseInitialBindingConfirmation{}, err
		}
		if initial == nil {
			return DatabaseInitialBindingConfirmation{}, dborderowner.ErrUnavailable
		}
		return *initial, nil
	}, nil
}

// NewBaoDatabaseCurrentOrderClient reads either the accepted pre-CAS order or
// the published order for the same decision, within a single request budget.
func NewBaoDatabaseCurrentOrderClient(receipt DatabaseEnrollmentReceipt, transport ownerhttp.Config,
	server [sha256.Size]byte, origin, prefix, decision string,
) (func(context.Context, dborderowner.Key) (*DatabaseInitialBindingConfirmation, *BaoDatabaseDataPKIConfirmation, error), error) {
	if !jwsv1.ValidJTI(decision) {
		return nil, dborderowner.ErrInvalid
	}
	return newBaoDatabaseInitialOrCurrentClient(receipt, transport, server, origin, prefix, decision, DatabasePublicationCurrentPath)
}

func newBaoDatabaseInitialOrCurrentClient(receipt DatabaseEnrollmentReceipt, transport ownerhttp.Config,
	server [sha256.Size]byte, origin, prefix, decision, path string,
) (func(context.Context, dborderowner.Key) (*DatabaseInitialBindingConfirmation, *BaoDatabaseDataPKIConfirmation, error), error) {
	digest, err := DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil || receipt.Version != DatabaseEnrollmentKubernetesVersion || server == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newDatabaseEnrollmentDirectoryClient(transport, path, DatabasePublicationReadLimit)
	if err != nil {
		return nil, err
	}
	pin := databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID, MountAccessor: receipt.BindingAccessor}
	kind := "initial"
	if decision != "" {
		kind = "current"
	}
	return func(ctx context.Context, key dborderowner.Key) (*DatabaseInitialBindingConfirmation, *BaoDatabaseDataPKIConfirmation, error) {
		if key.Scope != receipt.Scope {
			return nil, nil, dborderowner.ErrDenied
		}
		started := time.Now()
		result, err := awaitDatabasePublicationRead(ctx, client, timeout, DatabasePublicationReadRequest{Kind: kind, Key: key,
			Generation: receipt.Generation, ReceiptSHA256: digest, DecisionID: decision})
		if err != nil {
			return nil, nil, err
		}
		if reply := result.Initial; reply != nil {
			fact := reply.Confirmation
			entry := fact.Enrollment
			if reply.ServerSPKISHA256 != server || entry.OpenBao != pin || entry.Vault.Namespace != receipt.Namespace ||
				entry.Vault.KVMount != receipt.BindingMount {
				return nil, nil, dborderowner.ErrDenied
			}
			if _, err := planDatabaseInitialBinding(origin, prefix, entry); err != nil {
				return nil, nil, dborderowner.ErrDenied
			}
			return &fact, nil, nil
		}
		if reply := result.Publication; reply != nil {
			fact, err := ConfirmObservedBaoDatabasePublication(key, reply.WriterSessionID, reply.Observation, started)
			if err != nil || fact.ServerSPKISHA256 != server || fact.Publication.Enrollment != pin {
				return nil, nil, dborderowner.ErrUnavailable
			}
			return nil, &fact, nil
		}
		return nil, nil, dborderowner.ErrUnavailable
	}, nil
}
