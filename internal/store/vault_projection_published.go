// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// MaxVaultPublishedProjectionPage limits one page while allowing a complete,
// stable inventory to span multiple pages.
const MaxVaultPublishedProjectionPage = 128

var (
	ErrVaultPublishedProjectionCursor = errors.New("invalid Vault published projection cursor")
	ErrVaultPublishedProjectionEpoch  = errors.New("Vault published projection epoch changed")
)

// VaultPublishedProjectionVersion identifies an immutable published version.
// Head is true only for the current version of its live Vault item.
type VaultPublishedProjectionVersion struct {
	Kind, ItemID string
	Version      int64
	Head         bool
}

type VaultPublishedProjectionCursor struct {
	Epoch        int64
	Kind, ItemID string
	Version      int64
}

type VaultPublishedProjectionPage struct {
	Epoch    int64
	Versions []VaultPublishedProjectionVersion
	Next     *VaultPublishedProjectionCursor
}

// ReadVaultPublishedProjectionPage reads one page of live published versions
// for the exact Environment and confirms the observed epoch with WAL. A
// changed epoch invalidates the entire scan. A zero limit observes only the
// epoch and requires a nil cursor.
func (s *Store) ReadVaultPublishedProjectionPage(ctx context.Context, address Address,
	after *VaultPublishedProjectionCursor, limit int,
) (VaultPublishedProjectionPage, error) {
	if limit < 0 || limit > MaxVaultPublishedProjectionPage || (limit == 0 && after != nil) {
		return VaultPublishedProjectionPage{}, ErrVaultPublishedProjectionCursor
	}
	rowLimit := limit
	if limit > 0 {
		rowLimit++
	}
	var epoch *int64
	var kind, itemID string
	var version int64
	if after != nil {
		if after.Epoch < 0 || (after.Kind != "config" && after.Kind != "secret") || after.ItemID == "" || after.Version < 1 {
			return VaultPublishedProjectionPage{}, ErrVaultPublishedProjectionCursor
		}
		epoch, kind, itemID, version = new(after.Epoch), after.Kind, after.ItemID, after.Version
	}
	const query = `WITH target AS (
		SELECT e.vault_inventory_epoch FROM iori.environments AS e
		JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)
		AND e.confirmed AND a.confirmed
	)
	SELECT target.vault_inventory_epoch, found.kind, found.item_id, found.version, found.head
	FROM target LEFT JOIN LATERAL (
		SELECT v.kind, v.item_id, v.version, v.version = i.current_version AS head
		FROM iori.vault_versions AS v JOIN iori.vault_items AS i
		USING (account_id, project_id, application_id, environment_id, kind, item_id)
		JOIN iori.vault_intents AS w USING (account_id, project_id, application_id, environment_id, kind, item_id, operation_id)
		WHERE (v.account_id, v.project_id, v.application_id, v.environment_id) = ($1, $2, $3, $4)
		AND ($5::bigint IS NULL OR target.vault_inventory_epoch = $5)
		AND ($5 IS NULL OR (v.kind COLLATE "C", v.item_id COLLATE "C", v.version)
			> ($6::text COLLATE "C", $7::text COLLATE "C", $8))
		AND w.state = 'COMMITTED' AND i.current_version IS NOT NULL AND i.deleted_at IS NULL AND NOT i.abandoned
		ORDER BY v.kind COLLATE "C", v.item_id COLLATE "C", v.version LIMIT $9
	) AS found ON true ORDER BY found.kind COLLATE "C", found.item_id COLLATE "C", found.version`
	result := VaultPublishedProjectionPage{Versions: make([]VaultPublishedProjectionVersion, 0)}
	var observed bool
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, append(address.args(), epoch, kind, itemID, version, rowLimit)...)
		if err != nil {
			return false, fmt.Errorf("read published Vault projection: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var itemKind, id *string
			var itemVersion *int64
			var head *bool
			if err := rows.Scan(&result.Epoch, &itemKind, &id, &itemVersion, &head); err != nil {
				return false, fmt.Errorf("read published Vault projection version: %w", err)
			}
			observed = true
			if itemKind != nil {
				result.Versions = append(result.Versions, VaultPublishedProjectionVersion{
					Kind: *itemKind, ItemID: *id, Version: *itemVersion, Head: *head,
				})
			}
		}
		if err := rows.Err(); err != nil {
			return false, fmt.Errorf("finish published Vault projection: %w", err)
		}
		return true, nil
	})
	switch {
	case err != nil:
		return VaultPublishedProjectionPage{}, err
	case !observed:
		return VaultPublishedProjectionPage{}, ErrNotFound
	case epoch != nil && result.Epoch != *epoch:
		return VaultPublishedProjectionPage{}, ErrVaultPublishedProjectionEpoch
	}
	if len(result.Versions) > limit {
		result.Versions = result.Versions[:limit]
		last := result.Versions[limit-1]
		result.Next = &VaultPublishedProjectionCursor{Epoch: result.Epoch, Kind: last.Kind, ItemID: last.ItemID, Version: last.Version}
	}
	return result, nil
}
