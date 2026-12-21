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
	return s.readProviderOrder(ctx, key, publishedOrder)
}

// FindInitialBindingOrder is available only on the scoped effect writer.
// The accepted order must already have its provider resources pinned. Once
// publication commits the first-write authority can no longer be observed.
func (s *Store) FindInitialBindingOrder(ctx context.Context, key Key) (Order, store.WALApproval, error) {
	return s.readProviderOrder(ctx, key, initialBindingOrder)
}

type providerOrderRead uint8

const (
	publishedOrder providerOrderRead = iota
	publishedMetadata
	initialBindingOrder
)

func (s *Store) readProviderOrder(ctx context.Context, key Key, mode providerOrderRead) (Order, store.WALApproval, error) {
	metadataOnly := mode == publishedMetadata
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
		if err := authorizeRegistrySession(ctx, tx.Conn(), key.Scope, metadataOnly); err != nil {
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
		switch mode {
		case publishedOrder, publishedMetadata:
			found = order.Publication != nil
		case initialBindingOrder:
			found = order.Resources != nil && order.Publication == nil
		default:
			return false, ErrInvalid
		}
		approval = opened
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
