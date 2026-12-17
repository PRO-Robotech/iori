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
// intent includes its persisted coordinates, request fingerprint and the
// source version of the registration that authorizes the operation.
type VaultGrantIntent struct {
	State                     string
	Pending                   *VaultIntent
	Fingerprint               VaultFingerprint
	RegistrationSourceVersion string
}

// ReadVaultGrantIntent reads the exact intent and its live item head in one
// statement after opening the WAL authority. A grant still needs its own live
// authorization and the eventual publication must use the existing commit CAS.
func (s *Store) ReadVaultGrantIntent(ctx context.Context, address Address, kind, itemID, operationID string) (VaultGrantIntent, error) {
	return s.readVaultGrantIntent(ctx, address, kind, itemID, operationID, nil)
}

func (s *Store) readVaultGrantIntent(ctx context.Context, address Address, kind, itemID, operationID string,
	admit func(pgx.Tx) (bool, error),
) (VaultGrantIntent, error) {
	const query = `SELECT w.state, w.action, w.version, w.expected_version, w.nonce, w.path,
		w.owner_account_id, w.subject_id, w.subject_kind, w.client_id, w.keys, i.name, ` + vaultRegistrationSource + `, w.created_at,
		w.rule_version, w.hmac_key_id, w.request_mac,
		CASE WHEN w.action = 'create'
			THEN COALESCE(` + environmentConfirmationVersion + `, pg_catalog.date_trunc('second', e.created_at, 'UTC'))
			ELSE ` + vaultRegistrationSource + ` END,
		i.deleted_at IS NULL AND NOT i.abandoned AND COALESCE(i.current_version, 0) = w.expected_version
		FROM iori.vault_intents AS w JOIN iori.vault_items AS i
		USING (account_id, project_id, application_id, environment_id, kind, item_id)` + vaultRegistrationJoin + `
		JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
		JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE ` + vaultIntentScope + ` AND (w.kind, w.item_id, w.operation_id) = ($5, $6, $7)
		AND e.confirmed AND a.confirmed`
	var result VaultGrantIntent
	var absent error
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if admit != nil {
			enrolled, err := admit(tx)
			if err != nil {
				return false, err
			}
			if !enrolled {
				absent = ErrVaultHumanProjectionScopeNotEnrolled
				return true, nil
			}
		}
		pending := VaultIntent{Address: address, Kind: kind, ItemID: itemID, ID: operationID}
		var itemSource, registrationSource time.Time
		var current bool
		var fingerprint VaultFingerprint
		var mac []byte
		err := tx.QueryRow(ctx, query, append(address.args(), kind, itemID, operationID)...).Scan(
			&pending.State, &pending.Action, &pending.Version, &pending.ExpectedVersion, &pending.Nonce, &pending.Path,
			&pending.OwnerAccountID, &pending.Actor.SubjectID, &pending.Actor.SubjectKind, &pending.Actor.ClientID,
			&pending.Keys, &pending.Name, &itemSource, &pending.CreatedAt,
			&fingerprint.RuleVersion, &fingerprint.KeyID, &mac, &registrationSource, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			absent = ErrNotFound
			return true, nil
		}
		if err != nil {
			return false, fmt.Errorf("read Vault grant intent: %w", err)
		}
		switch pending.State {
		case VaultIntentClosed, VaultIntentCommitted:
			result.State = pending.State
		case VaultIntentPending:
			if !current {
				absent = ErrVaultVersionConflict
				return true, nil
			}
			if len(mac) != len(fingerprint.MAC) {
				return false, errors.New("invalid stored Vault intent fingerprint")
			}
			copy(fingerprint.MAC[:], mac)
			pending.SourceVersion = itemSource.UTC().Format(time.RFC3339Nano)
			pending.CreatedAt = pending.CreatedAt.UTC()
			result = VaultGrantIntent{
				State: pending.State, Pending: &pending, Fingerprint: fingerprint,
				RegistrationSourceVersion: registrationSource.UTC().Format(time.RFC3339Nano),
			}
		default:
			return false, errors.New("invalid stored Vault grant intent state")
		}
		return true, nil
	})
	if err != nil {
		return VaultGrantIntent{}, err
	}
	return result, absent
}

// ReadVaultGrantItem читает опубликованную версию и подтверждение её родителей
// одним запросом после допуска WAL. Нулевая версия выбирает текущую.
func (s *Store) ReadVaultGrantItem(ctx context.Context, address Address, kind, itemID string, version int64) (*VaultItem, error) {
	const query = `SELECT ` + vaultItemColumns + vaultItemFrom + `
		JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
		JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE ` + vaultVersionScoped + ` AND i.deleted_at IS NULL AND e.confirmed AND a.confirmed`
	var item *VaultItem
	var absent error
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		item, err = scanVaultVersion(tx.QueryRow(ctx, query, append(address.args(), kind, itemID, version)...))
		if errors.Is(err, ErrNotFound) {
			absent = ErrNotFound
			return true, nil
		}
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return item, absent
}
