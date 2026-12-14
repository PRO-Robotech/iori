// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

type PoolResolutionState string

const (
	PoolApplied          PoolResolutionState = "applied"
	PoolExpiredUnapplied PoolResolutionState = "expired-unapplied"
	PoolFencedUnapplied  PoolResolutionState = "fenced-unapplied"
)

type PoolResolution struct {
	State        PoolResolutionState
	CommandID    string
	IntentDigest string
	EdgeVersion  int64
	ExpiredAt    time.Time
}

// ResolvePoolPublication resolves an exact, potentially submitted pool publication.
// The route lock serializes this operation with the publisher's final CAS.
// A negative receipt occupies the same immutable command key as success.
func (o *FenceOwner) ResolvePoolPublication(ctx context.Context, fence Fence, command VerifiedPoolCommand, expectedIntent string) (PoolResolution, error) {
	if err := o.validate(fence); err != nil {
		return PoolResolution{}, err
	}
	if command.ExpectedEdgeVersion < 1 || command.RemovedAtRevision != 0 || !digestPattern.MatchString(expectedIntent) {
		return PoolResolution{}, ErrInvalid
	}
	selection, _, intent, err := verifiedPoolIntent(o.config.Scope, fence, command)
	if err != nil {
		return PoolResolution{}, err
	}
	if intent != expectedIntent {
		return PoolResolution{}, ErrConflict
	}
	expires := selection.ObservedAt.Add(PoolObservationLifetime)
	return withPoolResolutionFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState) (PoolResolution, error) {
		result, err := readExactPoolResolution(ctx, tx, key, command, intent, expires)
		if err != nil || result.State != "" {
			return result, err
		}
		if state.RemovedAtRevision != 0 || state.EdgeVersion < command.ExpectedEdgeVersion {
			return PoolResolution{}, ErrStale
		}
		if command.ExpectedEdgeVersion == 1 {
			// Keep the initial publication's virgin route requirement.
			if state.EdgeVersion != 1 || len(state.pool) != 0 || state.poolCommandID != nil {
				return PoolResolution{}, ErrStale
			}
		} else if len(state.pool) == 0 || state.poolCommandID == nil {
			// A successor needs an existing publication in the guarded layout.
			return PoolResolution{}, ErrStale
		}
		// A later edge version can include a drain-only advance. Under this
		// lock, an absent receipt and expiry exclude a former or future CAS
		// for this exact key. The serving pool and its version are untouched.
		const seal = `WITH measured AS MATERIALIZED (SELECT pg_catalog.clock_timestamp() AS at)
			INSERT INTO iori_route.commands (scope_key, command_id, intent_digest, expired_unapplied_at)
			SELECT $1, $2, $3, at FROM measured WHERE at >= $4::timestamptz
			RETURNING expired_unapplied_at`
		err = tx.QueryRow(ctx, seal, key.id, command.CommandID, intent, expires).Scan(&result.ExpiredAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolResolution{}, ErrStale
		}
		if err != nil {
			return PoolResolution{}, err
		}
		result.State = PoolExpiredUnapplied
		result.ExpiredAt = result.ExpiredAt.UTC()
		return result, nil
	})
}

// ResolvePriorPoolPublication reads one historical receipt under the current
// open fence. The route lock serializes the read with the publisher's final
// CAS. A WAL-confirmed absence with a strictly later durable fence excludes
// both an earlier commit and a future commit of the supplied prior command.
func (o *FenceOwner) ResolvePriorPoolPublication(ctx context.Context, fence, prior Fence, command VerifiedPoolCommand, expectedIntent string) (PoolResolution, error) {
	if err := o.validate(fence); err != nil {
		return PoolResolution{}, err
	}
	if !prior.valid() || prior.Revision < 1 || command.ExpectedEdgeVersion < 1 || command.ExpectedEdgeVersion == math.MaxInt64 ||
		command.RemovedAtRevision != 0 || !digestPattern.MatchString(expectedIntent) {
		return PoolResolution{}, ErrInvalid
	}
	if prior.Generation > fence.Generation || prior.Revision > fence.Revision ||
		(prior.Generation == fence.Generation && (prior.Revision == fence.Revision ||
			prior.ControllerID != fence.ControllerID || prior.TargetsDigest != fence.TargetsDigest)) {
		return PoolResolution{}, ErrStale
	}
	selection, _, intent, err := verifiedPoolIntent(o.config.Scope, prior, command)
	if err != nil {
		return PoolResolution{}, err
	}
	if intent != expectedIntent {
		return PoolResolution{}, ErrConflict
	}
	expires := selection.ObservedAt.Add(PoolObservationLifetime)
	return withPoolResolutionFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState) (PoolResolution, error) {
		if state.EdgeVersion < command.ExpectedEdgeVersion {
			return PoolResolution{}, ErrStale
		}
		result, err := readExactPoolResolution(ctx, tx, key, command, intent, expires)
		if err != nil {
			return PoolResolution{}, err
		}
		if result.EdgeVersion > state.EdgeVersion {
			return PoolResolution{}, ErrUnavailable
		}
		if result.State == "" {
			result.State = PoolFencedUnapplied
		}
		return result, nil
	})
}

func withPoolResolutionFence(ctx context.Context, o *FenceOwner, fence Fence,
	resolve func(pgx.Tx, routeKey, routeState) (PoolResolution, error),
) (PoolResolution, error) {
	return withOpenFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState, inventory []store.FenceTarget) (PoolResolution, error) {
		if !o.hasRolloutInventory(inventory) {
			return PoolResolution{}, ErrStale
		}
		slots, err := readRolloutSlots(ctx, tx, key)
		if err != nil {
			return PoolResolution{}, err
		}
		if !o.matchesRollout(slots) {
			return PoolResolution{}, ErrConflict
		}
		return resolve(tx, key, state)
	})
}

func readExactPoolResolution(ctx context.Context, tx pgx.Tx, key routeKey, command VerifiedPoolCommand, intent string, expires time.Time) (PoolResolution, error) {
	receipt, err := readPoolReceipt(ctx, tx, key, command.CommandID)
	if err != nil {
		return PoolResolution{}, err
	}
	if receipt.found() && receipt.intent != intent {
		return PoolResolution{}, ErrConflict
	}
	result := PoolResolution{CommandID: command.CommandID, IntentDigest: intent}
	switch {
	case receipt.version != nil:
		if *receipt.version != command.ExpectedEdgeVersion+1 {
			return PoolResolution{}, ErrConflict
		}
		result.State, result.EdgeVersion = PoolApplied, *receipt.version
	case receipt.expiredAt != nil:
		if receipt.expiredAt.Before(expires) {
			return PoolResolution{}, ErrUnavailable
		}
		result.State, result.ExpiredAt = PoolExpiredUnapplied, receipt.expiredAt.UTC()
	}
	return result, nil
}
