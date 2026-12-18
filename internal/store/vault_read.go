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

const (
	CloseVaultIntentRPC = "kacho.cloud.iori.v1.VaultMaintenance.CloseIntent"
	vaultRPCPrefix      = "kacho.cloud.iori.v1."
)

// VaultRPC returns the name used in receipt lookup and Environment audit.
func VaultRPC(kind, action string) string {
	var service, method string
	switch kind {
	case "secret":
		service = "SecretService"
	case "config":
		service = "ConfigService"
	default:
		return ""
	}
	switch action {
	case "create":
		method = "Create"
	case "confirm-registration":
		method = "ConfirmRegistration"
	case "update":
		method = "Update"
	case "delete":
		method = "Delete"
	case "read":
		method = "Get"
		if kind == "secret" {
			method = "ReadValue"
		}
	default:
		return ""
	}
	return vaultRPCPrefix + service + "." + method
}

// LocateVaultItem returns the minimum exact identity needed to authorize a read.
func (s *Store) LocateVaultItem(ctx context.Context, kind, itemID string) (*VaultItem, error) {
	const query = `SELECT account_id, project_id, application_id, environment_id, source_at, deleted_at,
		creator_id, creator_kind, creator_client_id FROM iori.locate_vault_item($1, $2)`
	item := VaultItem{ID: itemID, Kind: kind, Creator: new(Creator)}
	var source time.Time
	err := s.requestPool(ctx).QueryRow(ctx, query, kind, itemID).Scan(&item.Address.AccountID, &item.Address.ProjectID,
		&item.Address.ApplicationID, &item.Address.EnvironmentID, &source, &item.DeletedAt, &item.Creator.SubjectID,
		&item.Creator.SubjectKind, &item.Creator.ClientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("locate Vault item: %w", err)
	}
	item.SourceVersion = registrationversion.Format(source)
	return &item, nil
}

const vaultRegistrationJoin = ` LEFT JOIN iori.vault_registration_receipts AS r
	USING (account_id, project_id, application_id, environment_id, kind, item_id)`
const vaultRegistrationSource = `COALESCE(r.native_source_version, i.source_at)`
const vaultItemColumns = `i.account_id, i.project_id, i.application_id, i.environment_id, i.kind, i.item_id, i.name,
	` + vaultRegistrationSource + `, i.created_at, i.deleted_at, i.creator_id, i.creator_kind, i.creator_client_id, v.version, v.path,
	v.keys, v.created_at`
const vaultItemFrom = ` FROM iori.vault_items AS i JOIN iori.vault_versions AS v
	USING (account_id, project_id, application_id, environment_id, kind, item_id)
	JOIN iori.vault_intents AS w USING (account_id, project_id, application_id, environment_id, kind, item_id, operation_id)` + vaultRegistrationJoin
const vaultItemScoped = ` (i.account_id, i.project_id, i.application_id, i.environment_id) = ($1, $2, $3, $4)
	AND i.kind = $5 AND w.state = 'COMMITTED'`
const vaultVersionScoped = vaultItemScoped + `
	AND i.item_id = $6 AND v.version = COALESCE(NULLIF($7::bigint, 0), i.current_version)
	AND i.current_version IS NOT NULL`

func scanVaultItem(row pgx.Row) (VaultItem, error) {
	item := VaultItem{Creator: new(Creator)}
	var source time.Time
	err := row.Scan(&item.Address.AccountID, &item.Address.ProjectID, &item.Address.ApplicationID,
		&item.Address.EnvironmentID, &item.Kind, &item.ID, &item.Name, &source, &item.CreatedAt, &item.DeletedAt,
		&item.Creator.SubjectID, &item.Creator.SubjectKind, &item.Creator.ClientID, &item.Version, &item.Path,
		&item.Keys, &item.UpdatedAt)
	item.SourceVersion = registrationversion.Format(source)
	item.CreatedAt, item.UpdatedAt = item.CreatedAt.UTC(), item.UpdatedAt.UTC()
	if item.DeletedAt != nil {
		deletedAt := item.DeletedAt.UTC()
		item.DeletedAt = &deletedAt
	}
	return item, err
}

func readVaultVersion(ctx context.Context, tx pgx.Tx, address Address, kind, itemID string, version int64, allowDeleted bool) (*VaultItem, error) {
	const query = `SELECT ` + vaultItemColumns + vaultItemFrom + ` WHERE ` + vaultVersionScoped + ` AND ($8 OR i.deleted_at IS NULL)`
	return scanVaultVersion(tx.QueryRow(ctx, query, append(address.args(), kind, itemID, version, allowDeleted)...))
}

func scanVaultVersion(row pgx.Row) (*VaultItem, error) {
	item, err := scanVaultItem(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read Vault version metadata: %w", err)
	}
	return &item, nil
}

// ReadVaultItem reads a live published version, with version zero selecting the head.
func (s *Store) ReadVaultItem(ctx context.Context, address Address, kind, itemID string, version int64) (*VaultItem, error) {
	ctx = withWALOperation(ctx, "vault_metadata")
	var item *VaultItem
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		var err error
		item, err = readVaultVersion(ctx, tx, address, kind, itemID, version, false)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ScanVaultItems visits the current metadata from a single confirmed Environment snapshot.
func (s *Store) ScanVaultItems(ctx context.Context, address Address, kind string, q CatalogQuery, visit func(VaultItem) (bool, error)) error {
	const query = `SELECT ` + vaultItemColumns + vaultItemFrom + ` WHERE ` + vaultItemScoped +
		` AND v.version = i.current_version AND i.deleted_at IS NULL AND ($6::text = '' OR i.name = $6)
		AND ($7::timestamptz IS NULL OR (i.created_at, i.item_id COLLATE "C") > ($7, $8::text COLLATE "C"))
		ORDER BY i.created_at, i.item_id COLLATE "C" LIMIT $9`
	createdAt, itemID := q.position()
	return visitCatalogSnapshot(ctx, s, address, q, func(tx pgx.Tx) (pgx.Rows, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, query, append(address.args(), kind, q.Name, createdAt, itemID, q.Limit)...)
		if err != nil {
			return nil, fmt.Errorf("scan Vault metadata: %w", err)
		}
		return rows, nil
	}, scanVaultItem, func(batch []VaultItem) (bool, error) {
		for _, item := range batch {
			stop, err := visit(item)
			if stop || err != nil {
				return stop, err
			}
		}
		return false, nil
	})
}

func loadVaultReceiptItem(ctx context.Context, tx pgx.Tx, intent *VaultIntent) error {
	item, err := readVaultVersion(ctx, tx, intent.Address, intent.Kind, intent.ItemID, intent.Version, true)
	if err != nil {
		return err
	}
	// Tombstones are only part of the original Delete receipt.
	item.DeletedAt = nil
	if intent.Action == "delete" {
		item.DeletedAt = &intent.CommittedAt
		item.UpdatedAt = intent.CommittedAt
	}
	intent.Item = item
	return nil
}

// ReadVaultReceipt reads the original terminal metadata, even after a newer version or tombstone.
func (s *Store) ReadVaultReceipt(ctx context.Context, address Address, operationID string) (*VaultIntent, error) {
	var intent *VaultIntent
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		saved, err := readVaultIntent(ctx, tx, address, ` AND w.operation_id = $5 AND w.state = 'COMMITTED'`, operationID)
		if err != nil || saved == nil {
			return false, err
		}
		intent = &saved.VaultIntent
		return true, loadVaultReceiptItem(ctx, tx, intent)
	})
	if err != nil {
		return nil, err
	}
	return intent, nil
}

func (s *Store) locateVaultReceipt(ctx context.Context, operationID string) (*ReceiptScope, error) {
	const query = `SELECT account_id, project_id, application_id, environment_id, owner_account_id,
		subject_id, subject_kind, client_id, kind, item_id, action FROM iori.locate_vault_receipt($1)`
	scope := ReceiptScope{ID: operationID, Audience: PublicAudience}
	var action string
	err := s.requestPool(ctx).QueryRow(ctx, query, operationID).Scan(&scope.Address.AccountID, &scope.Address.ProjectID,
		&scope.Address.ApplicationID, &scope.Address.EnvironmentID, &scope.OwnerAccountID, &scope.SubjectID,
		&scope.SubjectKind, &scope.ClientID, &scope.VaultKind, &scope.VaultItemID, &action)
	var postgres *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || (errors.As(err, &postgres) && postgres.Code == "42883") {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("locate Vault operation: %w", err)
	}
	scope.RPC = VaultRPC(scope.VaultKind, action)
	return &scope, nil
}

// VaultReadAudit identifies a value disclosure authorized by the service.
type VaultReadAudit struct {
	Address                                 Address
	Actor                                   Creator
	Kind, ItemID, RequestID, OwnerAccountID string
	Version                                 int64
}

// AuditVaultRead rechecks eligibility and durably records the disclosure metadata.
func (s *Store) AuditVaultRead(ctx context.Context, audit VaultReadAudit) error {
	if audit.Version <= 0 {
		return ErrNotFound
	}
	ctx = withWALOperation(ctx, "vault_read_audit")
	audit.OwnerAccountID = receiptOwnerAccount(audit.Address, audit.OwnerAccountID)
	return s.protected(ctx, audit.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockVaultEnvironment(ctx, tx, audit.Address); err != nil {
			return false, err
		}
		version := audit.Version
		if audit.Kind == "config" {
			version = 0
		}
		item, err := readVaultVersion(ctx, tx, audit.Address, audit.Kind, audit.ItemID, version, false)
		if err != nil {
			return false, err
		}
		if item.Version != audit.Version {
			return false, ErrVaultVersionConflict
		}
		const insert = `INSERT INTO iori.vault_read_audit (account_id, project_id, application_id, environment_id,
			kind, item_id, version, request_id, owner_account_id, subject_id, subject_kind, client_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
		_, err = tx.Exec(ctx, insert, append(audit.Address.args(), audit.Kind, audit.ItemID, audit.Version, audit.RequestID,
			audit.OwnerAccountID, audit.Actor.SubjectID, audit.Actor.SubjectKind, audit.Actor.ClientID)...)
		if err != nil {
			return false, fmt.Errorf("audit Vault value read: %w", err)
		}
		return true, nil
	})
}
