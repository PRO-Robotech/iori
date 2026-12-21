// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

// ProviderOrderStatus is an immutable read snapshot from the installed effect
// writer. A publication includes the exact applied binding payload and plan
// for verifying its live version. It never supplies credentials.
type ProviderOrderStatus struct {
	Order                          Order
	WAL                            store.WALApproval
	FrozenPlan                     FrozenEffectPlan
	BindingPayloadDigest           string
	BindingPublishedMaterialDigest string
	Stopped                        bool
}

// ReadProviderOrderStatus returns the accepted order before or after physical
// provisioning. All facts share the same read-only, independently confirmed
// WAL boundary. Keep this reader inside the scoped effect owner.
func (s *Store) ReadProviderOrderStatus(ctx context.Context, key Key) (ProviderOrderStatus, error) {
	var result ProviderOrderStatus
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil || !s.config.EnvironmentScoped {
		return result, ErrUnavailable
	}
	if err := s.authorize(key); err != nil {
		return result, err
	}
	err := store.WithWALApproval(ctx, s.pool, s.wal, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx, wal store.WALApproval) (bool, error) {
		if err := authorizeRegistrySession(ctx, tx.Conn(), key.Scope, false); err != nil {
			return false, err
		}
		if err := checkEffectFenceRole(ctx, tx); err != nil {
			return false, err
		}
		accepted, err := readAccepted(ctx, tx, key)
		if err != nil || accepted == nil {
			return err == nil, err
		}
		result, err = s.readProviderStatusSnapshot(ctx, tx, *accepted)
		if err == nil {
			result.WAL = wal
		}
		return err == nil, err
	})
	if err != nil || ctx.Err() != nil {
		return ProviderOrderStatus{}, ErrUnavailable
	}
	if result.Order.Accepted.Key != key {
		return ProviderOrderStatus{}, ErrNotFound
	}
	return result, nil
}

func (s *Store) readProviderStatusSnapshot(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (ProviderOrderStatus, error) {
	var result ProviderOrderStatus
	order, err := s.readOrder(ctx, tx, accepted)
	if err != nil {
		return result, err
	}
	result.Order = order
	if order.Publication == nil {
		result.Stopped, err = providerOrderStopped(ctx, tx, accepted)
		return result, err
	}

	// Publication requires all resources and the binding outcome to have
	// been applied. Recheck the original binding and its open fence before
	// allowing a live read to corroborate that publication.
	closed, err := effectClosedAt(ctx, tx, accepted)
	if err != nil || !closed.IsZero() {
		return ProviderOrderStatus{}, ErrUnavailable
	}
	frozen, err := readFrozenEffectPlan(ctx, tx, accepted)
	if err != nil {
		return ProviderOrderStatus{}, err
	}
	dispatch, err := readEffectDispatch(ctx, tx, accepted, CreateBinding)
	if err != nil {
		return ProviderOrderStatus{}, err
	}
	resolution, err := readEffectResolution(ctx, tx, accepted, dispatch)
	if err != nil || resolution == nil || resolution.Outcome.Disposition != EffectApplied ||
		dispatch.Permit.Intent.ProviderPlanDigest != frozen.Digest || resolution.ResolvedAt.After(order.Publication.PublishedAt) {
		return ProviderOrderStatus{}, ErrUnavailable
	}
	result.FrozenPlan, result.BindingPayloadDigest = frozen, dispatch.Permit.Intent.BindingPayloadDigest
	result.BindingPublishedMaterialDigest = resolution.Outcome.PublishedMaterialDigest
	return result, nil
}

func providerOrderStopped(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (bool, error) {
	closed, err := effectClosedAt(ctx, tx, accepted)
	if err != nil || !closed.IsZero() {
		return !closed.IsZero(), err
	}
	for _, operation := range effectOperations {
		dispatch, err := readEffectDispatch(ctx, tx, accepted, operation)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		resolution, err := readEffectResolution(ctx, tx, accepted, dispatch)
		if err != nil {
			return false, err
		}
		if resolution != nil && resolution.Outcome.Disposition == EffectRejected {
			return true, nil
		}
	}
	return false, nil
}
