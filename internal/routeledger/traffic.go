// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// SwitchPool commits an exact command against the open fence. Requests already
// admitted to a removed destination remain part of the measured pool.
func (s *Store) SwitchPool(ctx context.Context, scope Scope, fence Fence, expectedVersion int64, commandID string, backends []Backend) (int64, error) {
	pool, valid := canonicalPool(backends)
	if !valid || !fence.valid() || fence.Revision == 0 || expectedVersion < 1 || !idPattern.MatchString(commandID) {
		return 0, ErrInvalid
	}
	intent, _, err := hashedJSON("iori/route-pool-command/v1", struct {
		Fence           Fence
		ExpectedVersion int64
		Pool            []Backend
	}{fence, expectedVersion, pool})
	if err != nil {
		return 0, ErrInvalid
	}
	return transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return 0, err
		}
		if state.Fence != fence || !state.Open {
			return 0, ErrStale
		}
		const lookup = `SELECT intent_digest, edge_version FROM ONLY iori_route.commands WHERE scope_key = $1 AND command_id = $2`
		var previous string
		var version int64
		err = tx.QueryRow(ctx, lookup, key.id, commandID).Scan(&previous, &version)
		if err == nil {
			if previous != intent {
				return 0, ErrConflict
			}
			return version, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return 0, err
		}
		if state.EdgeVersion != expectedVersion {
			return 0, ErrStale
		}
		destinations, err := readDestinations(ctx, tx, key, pool)
		if err != nil {
			return 0, err
		}
		if len(destinations) > maxDestinations {
			return 0, ErrDrainRequired
		}
		const change = `UPDATE ONLY iori_route.routes SET pool = $2, edge_version = edge_version + 1
			WHERE scope_key = $1 RETURNING edge_version`
		if err := tx.QueryRow(ctx, change, key.id, pool).Scan(&version); err != nil {
			return 0, err
		}
		const record = `INSERT INTO iori_route.commands (scope_key, command_id, intent_digest, edge_version) VALUES ($1, $2, $3, $4)`
		_, err = tx.Exec(ctx, record, key.id, commandID, intent, version)
		return version, err
	})
}

// Admit grants exactly one physical dispatch, after remote WAL confirmation.
// Reusing a request ID never returns a dispatch permit, even after Finish.
func (s *Store) Admit(ctx context.Context, scope Scope, requestID string) (Claim, error) {
	if !idPattern.MatchString(requestID) {
		return Claim{}, ErrInvalid
	}
	return transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (Claim, error) {
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return Claim{}, err
		}
		if len(state.pool) == 0 {
			return Claim{}, ErrNoBackend
		}
		digest := sha256.Sum256([]byte(requestID))
		backend := state.pool[binary.BigEndian.Uint64(digest[:8])%uint64(len(state.pool))]
		claim := Claim{Scope: scope, Fence: state.Fence, EdgeVersion: state.EdgeVersion, RequestID: requestID, Backend: backend}
		const insert = `INSERT INTO iori_route.requests (scope_key, request_id, backend, dispatch, completed)
			VALUES ($1, $2, $3, $4, false) ON CONFLICT (scope_key, request_id) DO NOTHING`
		inserted, err := tx.Exec(ctx, insert, key.id, requestID, backend, claim)
		if err != nil {
			return Claim{}, err
		}
		if inserted.RowsAffected() != 1 {
			return Claim{}, ErrConflict
		}
		return claim, nil
	})
}

// LookupClaim reconciles an uncertain response. It grants no physical dispatch.
func (s *Store) LookupClaim(ctx context.Context, scope Scope, requestID string) (RecordedClaim, error) {
	if !idPattern.MatchString(requestID) {
		return RecordedClaim{}, ErrInvalid
	}
	result, err := transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (RecordedClaim, error) {
		if _, err := lockRoute(ctx, tx, key); err != nil {
			return RecordedClaim{}, err
		}
		const query = `SELECT dispatch, completed FROM ONLY iori_route.requests WHERE scope_key = $1 AND request_id = $2`
		var recorded RecordedClaim
		err := tx.QueryRow(ctx, query, key.id, requestID).Scan(&recorded.Claim, &recorded.Completed)
		if errors.Is(err, pgx.ErrNoRows) {
			return RecordedClaim{}, nil
		}
		if err != nil || !recorded.Claim.valid(scope) || recorded.RequestID != requestID {
			return RecordedClaim{}, ErrUnavailable
		}
		return recorded, nil
	})
	if err == nil && result.RequestID == "" {
		return RecordedClaim{}, ErrRequestMissing
	}
	return result, err
}

// Finish records that an admitted request was independently proved stopped.
// A timeout or lack of a response is insufficient evidence to call it.
func (s *Store) Finish(ctx context.Context, scope Scope, claim Claim) error {
	return s.complete(ctx, scope, claim, nil)
}

func (s *Store) complete(ctx context.Context, scope Scope, claim Claim, outcome *HTTPOutcome) error {
	if !claim.valid(scope) {
		return ErrInvalid
	}
	var witness any
	if outcome != nil {
		witness = *outcome
	}
	_, err := transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (struct{}, error) {
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return struct{}{}, err
		}
		const complete = `UPDATE ONLY iori_route.requests SET completed = true, http_outcome = $4::jsonb
			WHERE scope_key = $1 AND request_id = $2 AND dispatch = $3::jsonb AND NOT completed`
		changed, err := tx.Exec(ctx, complete, key.id, claim.RequestID, claim, witness)
		if err != nil {
			return struct{}{}, err
		}
		if changed.RowsAffected() == 0 {
			const replay = `SELECT EXISTS (SELECT FROM ONLY iori_route.requests
				WHERE scope_key = $1 AND request_id = $2 AND dispatch = $3::jsonb AND completed
					AND http_outcome IS NOT DISTINCT FROM $4::jsonb)`
			var completed bool
			if err := tx.QueryRow(ctx, replay, key.id, claim.RequestID, claim, witness).Scan(&completed); err != nil {
				return struct{}{}, err
			}
			if !completed {
				return struct{}{}, ErrConflict
			}
			return struct{}{}, nil
		}
		if slices.Contains(state.pool, claim.Backend) {
			return struct{}{}, nil
		}
		// Removing the final outstanding request to a retired backend changes
		// the effective set, even though the configured pool stays the same.
		const version = `UPDATE ONLY iori_route.routes SET edge_version = edge_version + 1
			WHERE scope_key = $1 AND NOT EXISTS (SELECT FROM ONLY iori_route.requests
				WHERE scope_key = $1 AND backend = $2::jsonb AND NOT completed)`
		_, err = tx.Exec(ctx, version, key.id, claim.Backend)
		return struct{}{}, err
	})

	return err
}

func (s *Store) Snapshot(ctx context.Context, scope Scope) (Snapshot, error) {
	return transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (Snapshot, error) {
		// Hold the writers' route lock until after sampling the clock. The
		// timestamp must belong to the same effective pool and request counts.
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return Snapshot{}, err
		}
		destinations, err := readDestinations(ctx, tx, key, state.pool)
		if err != nil || len(destinations) > maxDestinations {
			return Snapshot{}, ErrUnavailable
		}
		result := Snapshot{FenceState: state.FenceState, Destinations: destinations}
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&result.MeasuredAt); err != nil {
			return Snapshot{}, err
		}
		result.MeasuredAt = result.MeasuredAt.UTC()
		return result, nil
	})
}

func readDestinations(ctx context.Context, tx pgx.Tx, key routeKey, pool []Backend) ([]Destination, error) {
	const query = `SELECT backend, count(*) FROM ONLY iori_route.requests
		WHERE scope_key = $1 AND NOT completed GROUP BY backend LIMIT $2`
	rows, err := tx.Query(ctx, query, key.id, maxDestinations+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byBackend := make(map[Backend]Destination, len(pool))
	for _, backend := range pool {
		byBackend[backend] = Destination{Backend: backend, Accepting: true}
	}
	for rows.Next() {
		var backend Backend
		var inFlight int64
		if err := rows.Scan(&backend, &inFlight); err != nil {
			return nil, err
		}
		if !validBackend(backend) || inFlight <= 0 {
			return nil, ErrUnavailable
		}
		byBackend[backend] = Destination{Backend: backend, Accepting: byBackend[backend].Accepting, InFlight: inFlight}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	destinations := make([]Destination, 0, len(byBackend))
	for _, destination := range byBackend {
		destinations = append(destinations, destination)
	}
	slices.SortFunc(destinations, func(a, b Destination) int { return compareBackends(a.Backend, b.Backend) })
	return destinations, nil
}
