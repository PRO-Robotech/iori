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

// VaultGrantIntent reports a scoped intent's state. Only a current PENDING
// intent includes the persisted coordinates and the source version of the
// registration that authorizes the operation.
type VaultGrantIntent struct {
	State                     string
	Pending                   *VaultIntent
	RegistrationSourceVersion string
}

// ReadVaultGrantIntent reads the exact intent and its live item head in one
// statement after opening the WAL authority. A grant still needs its own live
// authorization and the eventual publication must use the existing commit CAS.
func (s *Store) ReadVaultGrantIntent(ctx context.Context, address Address, kind, itemID, operationID string) (VaultGrantIntent, error) {
	const query = `SELECT w.state, w.action, w.version, w.expected_version, w.nonce, w.path,
		w.owner_account_id, w.subject_id, w.subject_kind, w.client_id, w.keys, i.name, i.source_at, w.created_at,
		CASE WHEN w.action = 'create' THEN e.created_at ELSE i.source_at END,
		i.deleted_at IS NULL AND NOT i.abandoned AND COALESCE(i.current_version, 0) = w.expected_version
		FROM iori.vault_intents AS w JOIN iori.vault_items AS i
		USING (account_id, project_id, application_id, environment_id, kind, item_id)
		JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
		JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE ` + vaultIntentScope + ` AND (w.kind, w.item_id, w.operation_id) = ($5, $6, $7)
		AND e.confirmed AND a.confirmed`
	var result VaultGrantIntent
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		pending := VaultIntent{Address: address, Kind: kind, ItemID: itemID, ID: operationID}
		var itemSource, registrationSource time.Time
		var current bool
		err := tx.QueryRow(ctx, query, append(address.args(), kind, itemID, operationID)...).Scan(
			&pending.State, &pending.Action, &pending.Version, &pending.ExpectedVersion, &pending.Nonce, &pending.Path,
			&pending.OwnerAccountID, &pending.Actor.SubjectID, &pending.Actor.SubjectKind, &pending.Actor.ClientID,
			&pending.Keys, &pending.Name, &itemSource, &pending.CreatedAt, &registrationSource, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		if err != nil {
			return false, fmt.Errorf("read Vault grant intent: %w", err)
		}
		switch pending.State {
		case VaultIntentClosed, VaultIntentCommitted:
			result.State = pending.State
		case VaultIntentPending:
			if !current {
				return false, ErrVaultVersionConflict
			}
			pending.SourceVersion = itemSource.UTC().Format(time.RFC3339)
			pending.CreatedAt = pending.CreatedAt.UTC()
			result = VaultGrantIntent{
				State: pending.State, Pending: &pending,
				RegistrationSourceVersion: registrationSource.UTC().Format(time.RFC3339),
			}
		default:
			return false, errors.New("invalid stored Vault grant intent state")
		}
		return true, nil
	})
	if err != nil {
		return VaultGrantIntent{}, err
	}
	return result, nil
}

// ReadVaultGrantItem читает опубликованную версию и подтверждение её родителей
// одним запросом после допуска WAL. Нулевая версия выбирает текущую.
func (s *Store) ReadVaultGrantItem(ctx context.Context, address Address, kind, itemID string, version int64) (*VaultItem, error) {
	const query = `SELECT ` + vaultItemColumns + vaultItemFrom + `
		JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
		JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE ` + vaultVersionScoped + ` AND i.deleted_at IS NULL AND e.confirmed AND a.confirmed`
	var item *VaultItem
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		item, err = scanVaultVersion(tx.QueryRow(ctx, query, append(address.args(), kind, itemID, version)...))
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}
