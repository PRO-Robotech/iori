// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ReadNativeRegistrationConfirmation returns the receipt that originally
// completed the exact confirmed reservation. Registration replays are excluded.
func (s *Store) ReadNativeRegistrationConfirmation(ctx context.Context, rpc, owner string, row Registration) (*Receipt, error) {
	if row.Creator == nil || !row.Confirmed || row.NativeSourceVersion.IsZero() {
		return nil, ErrNotFound
	}
	const query = `SELECT ` + receiptColumns + ` FROM iori.operation_receipts
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND rpc = $5 AND owner_account_id = $6 AND subject_id = $7 AND subject_kind = $8 AND client_id = $9
		AND result = 'confirmed' AND native_source_version = $10 AND audience = 'public'`
	var receipt *Receipt
	err := s.protected(ctx, row.Address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = scanReceipt(tx.QueryRow(ctx, query, append(row.Address.args(),
			rpc, owner, row.Creator.SubjectID, row.Creator.SubjectKind, row.Creator.ClientID, row.NativeSourceVersion)...))
		return true, err
	})
	return receipt, err
}

// ClaimRegistrationWorkload authorizes only the first workload ServiceAccount
// creation. The owning journal can replay its claim.
func (s *Store) ClaimRegistrationWorkload(ctx context.Context, reservation Receipt, claim string) (bool, error) {
	const query = `SELECT iori.claim_registration_workload($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	return s.claimRegistrationStage(ctx, query, reservation, claim)
}

// ClaimRegistrationFederation authorizes first federation for the exact
// ServiceAccount and creation operation independently verified by the caller.
// It can be claimed from a new journal once ServiceAccount creation was claimed.
func (s *Store) ClaimRegistrationFederation(ctx context.Context, reservation Receipt, claim, serviceAccountID, serviceAccountOperationID string) (bool, error) {
	const query = `SELECT iori.claim_registration_federation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	return s.claimRegistrationStage(ctx, query, reservation, claim, serviceAccountID, serviceAccountOperationID)
}

func (s *Store) claimRegistrationStage(ctx context.Context, query string, reservation Receipt, claim string, evidence ...any) (bool, error) {
	args := append(reservation.Address.args(), reservation.ID, reservation.OwnerAccountID,
		reservation.SubjectID, reservation.ClientID, reservation.RecoveryProfile, claim)
	args = append(args, evidence...)
	app := reservation.Address
	app.EnvironmentID = ""
	var claimed bool
	err := s.protected(ctx, app, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := tx.QueryRow(ctx, query, args...).Scan(&claimed); err != nil {
			return false, fmt.Errorf("claim registration stage: %w", err)
		}
		return claimed, nil
	})
	return claimed && err == nil, err
}
