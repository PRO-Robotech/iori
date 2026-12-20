// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

// FindProviderPublication reads the published order and the approval for that
// same read boundary on the active Environment-scoped writer. The approval
// is returned only after the independent WAL authority confirms the boundary.
func (s *Store) FindProviderPublication(ctx context.Context, key Key) (Order, store.WALApproval, error) {
	return s.findProviderPublication(ctx, key, false)
}

func (s *Store) findProviderPublication(ctx context.Context, key Key, metadataOnly bool) (Order, store.WALApproval, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil || !s.config.EnvironmentScoped {
		return Order{}, store.WALApproval{}, ErrUnavailable
	}
	if err := s.authorize(key); err != nil {
		return Order{}, store.WALApproval{}, err
	}
	var order Order
	var approval store.WALApproval
	var found bool
	err := store.WithWALApproval(ctx, s.pool, s.wal, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx, opened store.WALApproval) (bool, error) {
		if err := checkRegistryRole(ctx, tx.Conn(), key.Scope, metadataOnly); err != nil {
			return false, err
		}
		if !metadataOnly {
			if err := checkEffectFenceRole(ctx, tx); err != nil {
				return false, err
			}
		}
		accepted, err := readAccepted(ctx, tx, key)
		if err != nil {
			return false, err
		}
		if accepted == nil {
			return true, nil
		}
		order, err = s.readOrder(ctx, tx, *accepted)
		if err != nil {
			return false, err
		}
		found, approval = order.Publication != nil, opened
		return true, nil
	})
	if err != nil || ctx.Err() != nil {
		return Order{}, store.WALApproval{}, ErrUnavailable
	}
	if !found {
		return Order{}, store.WALApproval{}, ErrNotFound
	}
	return order, approval, nil
}
