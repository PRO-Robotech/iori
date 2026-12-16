// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/registrationversion"
)

type VaultRegistrationReceipt struct {
	Address                          Address
	Actor                            Creator
	Kind, ItemID                     string
	ID, CreateOperationID            string
	OwnerAccountID, Key, RequestID   string
	NativeSourceVersion, CommittedAt time.Time
}

// ConfirmVaultRegistration stores the first exact native version after the
// caller has checked Kaname. RLS binds the insert to the published v1 Create.
func (s *Store) ConfirmVaultRegistration(ctx context.Context, request VaultRegistrationReceipt) (*VaultRegistrationReceipt, error) {
	if !registrationversion.Valid(request.NativeSourceVersion) || request.Actor.SubjectKind != "user" {
		return nil, ErrNotFound
	}
	var receipt *VaultRegistrationReceipt
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockVaultEnvironment(ctx, tx, request.Address); err != nil {
			return false, err
		}
		current, err := readVaultRegistrationReceipt(ctx, tx, request.Address, ` AND (kind, item_id) = ($5, $6)`, request.Kind, request.ItemID)
		if err != nil {
			return false, err
		}
		if current != nil {
			if current.Actor != request.Actor || current.OwnerAccountID != request.OwnerAccountID ||
				current.CreateOperationID != request.CreateOperationID {
				return false, ErrNotFound
			}
			if !current.NativeSourceVersion.Equal(request.NativeSourceVersion) {
				return false, ErrProofConflict
			}
			if current.Key != request.Key {
				return false, ErrIdempotencyConflict
			}
			receipt = current
			return true, nil
		}
		receipt, err = insertVaultRegistrationReceipt(ctx, tx, request)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func insertVaultRegistrationReceipt(ctx context.Context, tx pgx.Tx, receipt VaultRegistrationReceipt) (*VaultRegistrationReceipt, error) {
	const insert = `INSERT INTO iori.vault_registration_receipts
		(account_id, project_id, application_id, environment_id, kind, item_id, operation_id,
		create_operation_id, owner_account_id, subject_id, client_id, idempotency_key, request_id, native_source_version)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
		FROM iori.vault_items WHERE ` + vaultItemScope + ` AND current_version IS NOT NULL AND deleted_at IS NULL
		RETURNING committed_at`
	args := append(receipt.Address.args(), receipt.Kind, receipt.ItemID, receipt.ID, receipt.CreateOperationID,
		receipt.OwnerAccountID, receipt.Actor.SubjectID, receipt.Actor.ClientID, receipt.Key, receipt.RequestID, receipt.NativeSourceVersion)
	err := tx.QueryRow(ctx, insert, args...).Scan(&receipt.CommittedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) && postgres.ConstraintName == "vault_registration_request_key" {
		return nil, ErrIdempotencyConflict
	}
	if err != nil {
		return nil, fmt.Errorf("store native Vault confirmation: %w", err)
	}
	receipt.NativeSourceVersion, receipt.CommittedAt = receipt.NativeSourceVersion.UTC(), receipt.CommittedAt.UTC()
	return &receipt, nil
}

// ReadVaultRegistrationReceipt loads only the exact public receipt after WAL
// admission in its resolved tenant scope.
func (s *Store) ReadVaultRegistrationReceipt(ctx context.Context, address Address, operationID string) (*VaultRegistrationReceipt, error) {
	var receipt *VaultRegistrationReceipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		var err error
		receipt, err = readVaultRegistrationReceipt(ctx, tx, address, ` AND operation_id = $5`, operationID)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func readVaultRegistrationReceipt(ctx context.Context, tx pgx.Tx, address Address, where string, args ...any) (*VaultRegistrationReceipt, error) {
	const query = `SELECT kind, item_id, operation_id, create_operation_id, owner_account_id, subject_id, client_id,
		idempotency_key, request_id, native_source_version, committed_at FROM iori.vault_registration_receipts
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)`
	receipt := VaultRegistrationReceipt{Address: address, Actor: Creator{SubjectKind: "user"}}
	err := tx.QueryRow(ctx, query+where, append(address.args(), args...)...).Scan(
		&receipt.Kind, &receipt.ItemID, &receipt.ID, &receipt.CreateOperationID, &receipt.OwnerAccountID,
		&receipt.Actor.SubjectID, &receipt.Actor.ClientID, &receipt.Key, &receipt.RequestID,
		&receipt.NativeSourceVersion, &receipt.CommittedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read native Vault confirmation: %w", err)
	}
	receipt.NativeSourceVersion, receipt.CommittedAt = receipt.NativeSourceVersion.UTC(), receipt.CommittedAt.UTC()
	return &receipt, nil
}
