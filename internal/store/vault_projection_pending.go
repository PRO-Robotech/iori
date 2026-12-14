// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// MaxPendingVaultProjectionIntents bounds one complete discovery snapshot.
const MaxPendingVaultProjectionIntents = 256

// VaultPendingProjectionIntent is the minimum durable identity of a reserved
// intent. Reconciliation resolves and authorizes candidates separately.
type VaultPendingProjectionIntent struct {
	Address                        Address
	Actor                          Creator
	Kind, ItemID, IntentID, Action string
	Version                        int64
}

// ReadVaultPendingProjectionIntents reads the full current set for one exact
// Environment and initiator, including an empty set, behind the WAL boundary.
func (s *Store) ReadVaultPendingProjectionIntents(ctx context.Context, address Address, actor Creator) ([]VaultPendingProjectionIntent, error) {
	const query = `SELECT w.account_id, w.project_id, w.application_id, w.environment_id, w.kind, w.item_id,
		w.operation_id, w.action, w.version, w.subject_id, w.subject_kind, w.client_id
		FROM iori.vault_intents AS w JOIN iori.vault_items AS i
		USING (account_id, project_id, application_id, environment_id, kind, item_id)
		JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
		JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE ` + vaultIntentScope + `
		AND (w.owner_account_id, w.subject_id, w.subject_kind, w.client_id) = ($1, $5, $6, $7)
		AND w.state = 'PENDING' AND e.confirmed AND a.confirmed AND i.deleted_at IS NULL AND NOT i.abandoned
		AND COALESCE(i.current_version, 0) = w.expected_version
		ORDER BY w.operation_id COLLATE "C" LIMIT $8`
	snapshot := make([]VaultPendingProjectionIntent, 0)
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, append(address.args(), actor.SubjectID, actor.SubjectKind, actor.ClientID,
			MaxPendingVaultProjectionIntents+1)...)
		if err != nil {
			return false, fmt.Errorf("read pending Vault projection: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var intent VaultPendingProjectionIntent
			if err := rows.Scan(&intent.Address.AccountID, &intent.Address.ProjectID, &intent.Address.ApplicationID,
				&intent.Address.EnvironmentID, &intent.Kind, &intent.ItemID, &intent.IntentID, &intent.Action,
				&intent.Version, &intent.Actor.SubjectID, &intent.Actor.SubjectKind, &intent.Actor.ClientID); err != nil {
				return false, fmt.Errorf("read pending Vault projection intent: %w", err)
			}
			snapshot = append(snapshot, intent)
		}
		if err := rows.Err(); err != nil {
			return false, fmt.Errorf("finish pending Vault projection: %w", err)
		}
		return true, nil
	})
	switch {
	case err != nil:
		return nil, err
	case len(snapshot) > MaxPendingVaultProjectionIntents:
		return nil, ErrResourceLimit
	default:
		return snapshot, nil
	}
}
