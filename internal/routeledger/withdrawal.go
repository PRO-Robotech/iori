// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"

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
		if state.EdgeVersion != change.ExpectedVersion {
			return 0, ErrStale
		}
		if command == restoreRoute {
			if state.removedAtRevision == nil || *state.removedAtRevision != removedAtRevision ||
				fence.Revision <= *state.withdrawnFenceRevision {
				return 0, ErrStale
			}
		} else if state.removedAtRevision != nil && (command == switchPool || removedAtRevision <= *state.removedAtRevision) {
			return 0, ErrStale
		}
		action := DeclareRoute
		switch command {
		case withdrawRoute:
			action = RetireRoute
		case restoreRoute:
			action = RestoreRoute
		}
		if err := s.declarations.AuthorizeRoute(ctx, DeclarationIntent{Scope: scope, Fence: fence,
			Action: action, RemovedAtRevision: removedAtRevision}); err != nil {
			return 0, err
		}
		destinations, err := readDestinations(ctx, tx, key, pool)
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
		const update = `UPDATE ONLY iori_route.routes SET pool = $2, removed_at_revision = $3,
			withdrawn_fence_revision = $4, edge_version = edge_version + 1
			WHERE scope_key = $1 RETURNING edge_version`
		if err := tx.QueryRow(ctx, update, key.id, pool, episode, withdrawalFence).Scan(&version); err != nil {
			return 0, err
		}
		const record = `INSERT INTO iori_route.commands (scope_key, command_id, intent_digest, edge_version) VALUES ($1, $2, $3, $4)`
		_, err = tx.Exec(ctx, record, key.id, commandID, intent, version)
		return version, err
	})
}
