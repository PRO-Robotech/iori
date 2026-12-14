// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type VaultCloseRequest struct {
	Address                                          Address
	IntentID, OperationID, RequestID, OwnerAccountID string
	Actor                                            Creator
	Key, Reason, TicketID                            string
	Fingerprint                                      VaultFingerprint
	MatchFingerprint                                 func(ruleVersion int64, keyID string) ([32]byte, error)
}

type VaultCloseReceipt struct {
	Intent                                   VaultIntent
	ID, AuditID, Reason, TicketID, RequestID string
	ClosedAt                                 time.Time
}

// CloseVaultIntent seals exactly one pending intent after the caller has checked maintenance authorization.
func (s *Store) CloseVaultIntent(ctx context.Context, request VaultCloseRequest) (*VaultCloseReceipt, error) {
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
	var receipt *VaultCloseReceipt
	terminal := false
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockVaultEnvironment(ctx, tx, request.Address); err != nil {
			return false, err
		}
		prior, err := findVaultClose(ctx, tx, request)
		if err != nil {
			return false, err
		}
		if prior != nil {
			receipt = prior
			return true, nil
		}

		saved, err := readVaultIntent(ctx, tx, request.Address, ` AND w.operation_id = $5`, request.IntentID)
		if err != nil {
			return false, err
		}
		if saved == nil {
			return false, ErrNotFound
		}
		if saved.State != VaultIntentPending {
			terminal = true
			return true, nil
		}
		receipt, err = closeVaultIntent(ctx, tx, request, &saved.VaultIntent)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	if terminal {
		return nil, ErrVaultIntentTerminal
	}
	return receipt, nil
}

func findVaultClose(ctx context.Context, tx pgx.Tx, request VaultCloseRequest) (*VaultCloseReceipt, error) {
	const query = `SELECT operation_id, close_operation_id, audit_id::text, close_reason, close_ticket_id, request_id,
		committed_at, close_rule_version, close_hmac_key_id, close_mac FROM iori.vault_intents AS w
		WHERE ` + vaultIntentScope + ` AND state = 'CLOSED' AND (close_owner_account_id, close_subject_kind,
			close_subject_id, close_client_id, close_key) = ($5, $6, $7, $8, $9)`
	var receipt VaultCloseReceipt
	var intentID string
	var saved VaultFingerprint
	var mac []byte
	err := tx.QueryRow(ctx, query, append(request.Address.args(), request.OwnerAccountID, request.Actor.SubjectKind,
		request.Actor.SubjectID, request.Actor.ClientID, request.Key)...).
		Scan(&intentID, &receipt.ID, &receipt.AuditID, &receipt.Reason, &receipt.TicketID, &receipt.RequestID,
			&receipt.ClosedAt, &saved.RuleVersion, &saved.KeyID, &mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Vault close receipt: %w", err)
	}
	if intentID != request.IntentID || receipt.Reason != request.Reason || receipt.TicketID != request.TicketID {
		return nil, ErrIdempotencyConflict
	}
	copy(saved.MAC[:], mac)
	if err := matchVaultFingerprint(request.Fingerprint, saved, request.MatchFingerprint); err != nil {
		return nil, err
	}
	intent, err := readVaultIntent(ctx, tx, request.Address, ` AND w.operation_id = $5`, intentID)
	if err != nil {
		return nil, err
	}
	if intent == nil {
		return nil, errors.New("Vault close receipt has no intent")
	}
	receipt.Intent = intent.VaultIntent
	receipt.ClosedAt = receipt.ClosedAt.UTC()
	return &receipt, nil
}

func closeVaultIntent(ctx context.Context, tx pgx.Tx, request VaultCloseRequest, intent *VaultIntent) (*VaultCloseReceipt, error) {
	at, err := databaseCommitTime(ctx, tx)
	if err != nil {
		return nil, err
	}
	if intent.Action == "create" {
		const abandon = `UPDATE iori.vault_items SET abandoned = true WHERE ` + vaultItemScope +
			` AND current_version IS NULL AND NOT abandoned`
		tag, err := tx.Exec(ctx, abandon, append(intent.Address.args(), intent.Kind, intent.ItemID)...)
		if err != nil {
			return nil, vaultWriteError("abandon reserved Vault item", err)
		}
		if tag.RowsAffected() != 1 {
			return nil, ErrVaultVersionConflict
		}
	}
	const finish = `UPDATE iori.vault_intents AS w SET state = 'CLOSED', committed_at = $6,
		audit_id = pg_catalog.gen_random_uuid(), request_id = $7, close_operation_id = $8, close_owner_account_id = $9,
		close_subject_id = $10, close_subject_kind = $11, close_client_id = $12, close_key = $13,
		close_rule_version = $14, close_hmac_key_id = $15, close_mac = $16, close_reason = $17, close_ticket_id = $18
		WHERE ` + vaultIntentScope + ` AND operation_id = $5 AND state = 'PENDING' RETURNING audit_id::text`
	err = tx.QueryRow(ctx, finish, append(intent.Address.args(), intent.ID, at, request.RequestID, request.OperationID,
		request.OwnerAccountID, request.Actor.SubjectID, request.Actor.SubjectKind, request.Actor.ClientID, request.Key,
		request.Fingerprint.RuleVersion, request.Fingerprint.KeyID, request.Fingerprint.MAC[:], request.Reason, request.TicketID)...).
		Scan(&intent.AuditID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrVaultIntentTerminal
	}
	if err != nil {
		return nil, vaultWriteError("commit Vault close receipt and audit", err)
	}
	intent.State, intent.CommittedAt, intent.RequestID = VaultIntentClosed, at, request.RequestID
	return &VaultCloseReceipt{Intent: *intent, ID: request.OperationID, AuditID: intent.AuditID, Reason: request.Reason,
		TicketID: request.TicketID, RequestID: request.RequestID, ClosedAt: at}, nil
}
