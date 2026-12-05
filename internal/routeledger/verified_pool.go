// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// MaxPoolInstances bounds one selection of ready Pods for a route.
	MaxPoolInstances = 50
	// PoolObservationLifetime bounds the age of readiness at publication.
	PoolObservationLifetime = 5 * time.Second
)

type PoolSelection struct {
	InstanceIDs []string
	ObservedAt  time.Time
}

type PoolQuery struct {
	Scope     Scope
	Fence     Fence
	Selection PoolSelection
}

// PoolAuthority independently verifies the approved workload identities and
// current readiness of the exact selected Pods for this route and fence.
type PoolAuthority interface {
	AuthorizeRoutePool(context.Context, PoolQuery) ([]Backend, error)
}

type VerifiedPoolCommand struct {
	Selection                              PoolSelection
	RemovedAtRevision, ExpectedEdgeVersion int64
	CommandID                              string
}

// ChangeVerifiedPool publishes a verified selection on the open fence. A
// positive RemovedAtRevision restores that exact withdrawal episode.
func (o *FenceOwner) ChangeVerifiedPool(ctx context.Context, fence Fence, command VerifiedPoolCommand) (int64, error) {
	if err := o.validate(fence); err != nil {
		return 0, err
	}
	selection, valid := canonicalPoolSelection(command.Selection)
	removedAt := command.RemovedAtRevision
	if !valid || fence.Revision == 0 || command.ExpectedEdgeVersion < 1 || !idPattern.MatchString(command.CommandID) ||
		(removedAt != 0 && (removedAt < 2 || removedAt > fence.Revision)) {
		return 0, ErrInvalid
	}
	action := switchPool
	if removedAt != 0 {
		action = restoreRoute
	}
	scope := o.config.Scope
	change := poolChange{Fence: fence, ExpectedVersion: command.ExpectedEdgeVersion, RemovedAtRevision: removedAt}
	intent, _, err := hashedJSON("iori/route-verified-pool-command/v1", struct {
		Scope                                  Scope
		Fence                                  Fence
		Action                                 poolCommand
		Selection                              PoolSelection
		RemovedAtRevision, ExpectedEdgeVersion int64
	}{scope, fence, action, selection, removedAt, change.ExpectedVersion})
	if err != nil {
		return 0, ErrInvalid
	}
	if _, err := o.authorize(ctx, fence, false); err != nil {
		return 0, err
	}

	check := func(tx pgx.Tx, key routeKey) (int64, error) {
		state, err := lockRoute(ctx, tx, key)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (state.Fence != fence || !state.Open)) {
			return 0, ErrStale
		}
		if err != nil {
			return 0, err
		}
		receipt, err := readPoolReceipt(ctx, tx, key, command.CommandID)
		if err != nil {
			return 0, err
		}
		if receipt.version != 0 {
			if _, err := o.authorize(ctx, fence, false); err != nil {
				return 0, err
			}
			return receipt.replay(intent)
		}
		return 0, checkPoolTransition(action, change, state)
	}
	version, err := transact(ctx, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		version, err := check(tx, key)
		if err != nil || version != 0 {
			return version, err
		}
		if o.config.PoolAuthority == nil || o.ledger.declarations == nil {
			return 0, ErrUnavailable
		}
		const fresh = `SELECT pg_catalog.clock_timestamp() <@ pg_catalog.tstzrange($1, $2, '[)')`
		var current bool
		if err := tx.QueryRow(ctx, fresh, selection.ObservedAt, selection.ObservedAt.Add(PoolObservationLifetime)).Scan(&current); err != nil {
			return 0, err
		}
		if !current {
			return 0, ErrStale
		}
		return 0, nil
	})
	if err != nil || version != 0 {
		return version, err
	}

	// Workload observation can block independently of the route ledger. Its
	// result is usable only if the command still passes the final locked CAS.
	query := PoolQuery{Scope: scope, Fence: fence, Selection: PoolSelection{
		InstanceIDs: slices.Clone(selection.InstanceIDs), ObservedAt: selection.ObservedAt,
	}}
	observation, cancel := context.WithTimeout(ctx, PoolObservationLifetime)
	backends, err := o.config.PoolAuthority.AuthorizeRoutePool(observation, query)
	observationErr := observation.Err()
	cancel()
	if err != nil {
		return 0, err
	}
	if observationErr != nil {
		return 0, ErrUnavailable
	}
	change.Pool, valid = verifiedBackends(backends, selection.InstanceIDs)
	if !valid {
		return 0, ErrUnavailable
	}
	return transact(ctx, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		version, err := check(tx, key)
		if err != nil || version != 0 {
			return version, err
		}
		if _, err := o.authorize(ctx, fence, false); err != nil {
			return 0, err
		}
		return o.ledger.writePoolChange(ctx, tx, key, scope, command.CommandID, intent, action, change, &selection.ObservedAt)
	})
}

func canonicalPoolSelection(selection PoolSelection) (PoolSelection, bool) {
	observedAt := selection.ObservedAt.UTC()
	if len(selection.InstanceIDs) == 0 || len(selection.InstanceIDs) > MaxPoolInstances ||
		observedAt.IsZero() || observedAt.Year() < 1 || observedAt.Year() > 9999 ||
		!observedAt.Equal(observedAt.Truncate(time.Millisecond)) {
		return PoolSelection{}, false
	}
	ids := slices.Clone(selection.InstanceIDs)
	slices.Sort(ids)
	for i, id := range ids {
		if !idPattern.MatchString(id) || (i > 0 && id == ids[i-1]) {
			return PoolSelection{}, false
		}
	}
	return PoolSelection{InstanceIDs: ids, ObservedAt: observedAt}, true
}

func verifiedBackends(backends []Backend, ids []string) ([]Backend, bool) {
	if len(backends) != len(ids) {
		return nil, false
	}
	pool, valid := canonicalPool(backends)
	if !valid {
		return nil, false
	}
	remaining := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		remaining[id] = struct{}{}
	}
	for _, backend := range pool {
		if _, present := remaining[backend.PodUID]; !present {
			return nil, false
		}
		delete(remaining, backend.PodUID)
	}
	return pool, true
}
