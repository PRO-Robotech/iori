// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
)

const (
	DeleteEnvironmentRPC = "kacho.cloud.iori.v1.EnvironmentService.Delete"
	ResultDiscarded      = "discarded"
)

var ErrEnvironmentDeletionIneligible = errors.New("only unused standalone environment reservations can be discarded")

// DeleteEnvironmentReservation releases an unused standalone reservation's name.
// Its original ID, receipts and audit records continue to exist.
func (s *Store) DeleteEnvironmentReservation(ctx context.Context, request ReservationRequest) (*Receipt, error) {
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockReservationParent(ctx, tx, request.Address, CreateEnvironmentRPC); err != nil {
			return false, err
		}
		const lookup = `SELECT ` + receiptColumns + ` FROM iori.operation_receipts
			WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
			AND rpc = '` + DeleteEnvironmentRPC + `'`
		existing, err := scanReceipt(tx.QueryRow(ctx, lookup, request.Address.args()...))
		if err != nil {
			return false, err
		}
		if existing != nil {
			// There can be only one deletion for this immutable ID. A fresh
			// invocation by the original actor is also safe after a lost reply.
			if existing.OwnerAccountID != request.OwnerAccountID || existing.SubjectID != request.SubjectID ||
				existing.SubjectKind != request.SubjectKind || existing.ClientID != request.ClientID {
				return false, ErrNotFound
			}
			if existing.RuleVersion != request.RuleVersion || !bytes.Equal(existing.RequestHash, request.RequestHash) {
				return false, ErrIdempotencyConflict
			}
			receipt = existing
			return true, nil
		}

		committedAt, err := databaseCommitTime(ctx, tx)
		if err != nil {
			return false, err
		}
		receipt = &Receipt{
			ID: request.OperationID, Key: request.Key, SubjectID: request.SubjectID, SubjectKind: request.SubjectKind,
			ClientID: request.ClientID, RPC: DeleteEnvironmentRPC, Result: ResultDiscarded, Address: request.Address,
			RequestHash: request.RequestHash, RuleVersion: request.RuleVersion, CommittedAt: committedAt,
			OwnerAccountID: request.OwnerAccountID,
		}
		if err := writeReceipt(ctx, tx, *receipt, request.RequestID, nil); err != nil {
			fault, schema := schemaFault(err)
			if fault.Is(pgfault.Check) && schema == "iori" {
				switch fault.Constraint {
				case "discard_environment_not_found":
					return false, ErrNotFound
				case "discard_environment_ineligible":
					return false, ErrEnvironmentDeletionIneligible
				}
			}
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}
