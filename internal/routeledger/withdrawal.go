// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type poolCommand string

const (
	switchPool    poolCommand = "iori/route-pool-command/v1"
	withdrawRoute poolCommand = "iori/route-withdraw-command/v1"
	restoreRoute  poolCommand = "iori/route-restore-command/v1"
)

type DeclarationAction string

const (
	DeclareRoute DeclarationAction = "declare"
	RetireRoute  DeclarationAction = "retire"
	RestoreRoute DeclarationAction = "restore"
)

type DeclarationIntent struct {
	Scope             Scope
	Fence             Fence
	Action            DeclarationAction
	RemovedAtRevision int64
}

// DeclarationAuthority authorizes the exact command under its ledger lock.
// Its independent read must confirm the same current assignment and desired
// declaration. It must not call back into the route ledger.
type DeclarationAuthority interface {
	AuthorizeRoute(context.Context, DeclarationIntent) error
}

// poolChange preserves the established SwitchPool payload when the command has
// no retirement episode. Each command type has its own digest domain.
type poolChange struct {
	Fence             Fence
	ExpectedVersion   int64
	Pool              []Backend
	RemovedAtRevision int64 `json:",omitempty"`
}

// Withdraw stops new admissions for an exact removal episode. Outstanding
// admissions remain visible until they are independently proved complete or
// stopped. Advancing the fence preserves the episode and leaves admissions
// closed. A newer removal can replace an episode whose reintroduction was
// skipped, once the authority confirms the new episode.
func (s *Store) Withdraw(ctx context.Context, scope Scope, fence Fence, removedAtRevision, expectedVersion int64, commandID string) (int64, error) {
	return s.changePool(ctx, scope, commandID, withdrawRoute, poolChange{
		Fence: fence, ExpectedVersion: expectedVersion, Pool: []Backend{}, RemovedAtRevision: removedAtRevision,
	})
}

// Restore accepts new traffic for the withdrawn route under a later revision.
// The authority verifies reintroduction in the current desired declaration.
// The caller separately verifies that the selected backends may serve it.
func (s *Store) Restore(ctx context.Context, scope Scope, fence Fence, removedAtRevision, expectedVersion int64, commandID string, backends []Backend) (int64, error) {
	return s.changePool(ctx, scope, commandID, restoreRoute, poolChange{
		Fence: fence, ExpectedVersion: expectedVersion, Pool: backends, RemovedAtRevision: removedAtRevision,
	})
}

func (s *Store) changePool(ctx context.Context, scope Scope, commandID string, command poolCommand, change poolChange) (int64, error) {
	return s.changePoolAuthorized(ctx, scope, commandID, command, change, nil)
}

func (s *Store) changePoolAuthorized(ctx context.Context, scope Scope, commandID string, command poolCommand, change poolChange, authorize func() error) (int64, error) {
	if s.declarations == nil {
		return 0, ErrUnavailable
	}
	pool, valid := canonicalPool(change.Pool)
	fence, removedAtRevision := change.Fence, change.RemovedAtRevision
	if !valid || !fence.valid() || fence.Revision == 0 || change.ExpectedVersion < 1 || !idPattern.MatchString(commandID) {
		return 0, ErrInvalid
	}
	if (command != switchPool && (removedAtRevision < 2 || removedAtRevision > fence.Revision)) ||
		(command == restoreRoute && len(pool) == 0) {
		return 0, ErrInvalid
	}
	change.Pool = pool
	intent, _, err := hashedJSON(string(command), change)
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
		if authorize != nil {
			if err := authorize(); err != nil {
				return 0, err
			}
		}
		receipt, err := readPoolReceipt(ctx, tx, key, commandID)
		if err != nil {
			return 0, err
		}
		if receipt.found() {
			return receipt.replay(intent)
		}
		if err := checkPoolTransition(command, change, state); err != nil {
			return 0, err
		}
		return s.writePoolChange(ctx, tx, key, scope, commandID, intent, command, state, change, nil, s.declarations.AuthorizeRoute)
	})
}

type poolReceipt struct {
	intent    string
	version   *int64
	expiredAt *time.Time
}

func readPoolReceipt(ctx context.Context, tx pgx.Tx, key routeKey, commandID string) (poolReceipt, error) {
	const lookup = `SELECT intent_digest, edge_version, expired_unapplied_at FROM ONLY iori_route.commands WHERE scope_key = $1 AND command_id = $2`
	var receipt poolReceipt
	err := tx.QueryRow(ctx, lookup, key.id, commandID).Scan(&receipt.intent, &receipt.version, &receipt.expiredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return poolReceipt{}, nil
	}
	if err != nil {
		return poolReceipt{}, err
	}
	if !digestPattern.MatchString(receipt.intent) || (receipt.version == nil) == (receipt.expiredAt == nil) ||
		(receipt.version != nil && *receipt.version <= 0) || (receipt.expiredAt != nil && receipt.expiredAt.Unix() <= 0) {
		return poolReceipt{}, ErrUnavailable
	}
	return receipt, nil
}

func (r poolReceipt) found() bool { return r.intent != "" }

func (r poolReceipt) replay(intent string) (int64, error) {
	if r.intent != intent || r.version == nil {
		return 0, ErrConflict
	}
	return *r.version, nil
}

func checkPoolTransition(command poolCommand, change poolChange, state routeState) error {
	if state.EdgeVersion != change.ExpectedVersion {
		return ErrStale
	}
	removedAtRevision := change.RemovedAtRevision
	if command == restoreRoute {
		if state.removedAtRevision == nil || *state.removedAtRevision != removedAtRevision ||
			change.Fence.Revision <= *state.withdrawnFenceRevision {
			return ErrStale
		}
	} else if state.removedAtRevision != nil && (command == switchPool || removedAtRevision <= *state.removedAtRevision) {
		return ErrStale
	}
	return nil
}

func (s *Store) writePoolChange(ctx context.Context, tx pgx.Tx, key routeKey, scope Scope, commandID, intent string,
	command poolCommand, state routeState, change poolChange, evidence *PoolEvidence,
	authorizeDeclaration func(context.Context, DeclarationIntent) error,
) (int64, error) {
	if err := checkRolloutPublication(ctx, tx, key, command, state, change, evidence); err != nil {
		return 0, err
	}
	fence, removedAtRevision := change.Fence, change.RemovedAtRevision
	action := DeclareRoute
	switch command {
	case withdrawRoute:
		action = RetireRoute
	case restoreRoute:
		action = RestoreRoute
	}
	if err := authorizeDeclaration(ctx, DeclarationIntent{Scope: scope, Fence: fence,
		Action: action, RemovedAtRevision: removedAtRevision}); err != nil {
		return 0, err
	}
	destinations, err := readDestinations(ctx, tx, key, change.Pool)
	if err != nil {
		return 0, err
	}
	if len(destinations) > maxDestinations {
		return 0, ErrDrainRequired
	}
	var episode, withdrawalFence *int64
	if command == withdrawRoute {
		episode, withdrawalFence = &removedAtRevision, &fence.Revision
	}
	var publication *string
	var observedAt, expiry *time.Time
	if evidence != nil {
		at := evidence.ObservedAt.UTC()
		end := at.Add(PoolObservationLifetime)
		publication, observedAt, expiry = &commandID, &at, &end
	}
	version := change.ExpectedVersion + 1
	const record = `INSERT INTO iori_route.commands (scope_key, command_id, intent_digest, edge_version, workload_provenance)
		VALUES ($1, $2, $3, $4, $5)`
	if _, err := tx.Exec(ctx, record, key.id, commandID, intent, version, evidence); err != nil {
		return 0, err
	}
	const update = `UPDATE ONLY iori_route.routes SET pool = $2, removed_at_revision = $3,
		withdrawn_fence_revision = $4, edge_version = edge_version + 1, pool_command_id = $8
		WHERE scope_key = $1 AND edge_version = $5
			AND ($6::timestamptz IS NULL OR pg_catalog.clock_timestamp() <@ pg_catalog.tstzrange($6, $7, '[)'))`
	updated, err := tx.Exec(ctx, update, key.id, change.Pool, episode, withdrawalFence, change.ExpectedVersion, observedAt, expiry, publication)
	if err != nil {
		return 0, err
	}
	if updated.RowsAffected() != 1 {
		return 0, ErrStale
	}
	if observedAt != nil {
		if err := checkPoolObservation(ctx, tx, *observedAt); err != nil {
			return 0, err
		}
	}
	return version, nil
}
