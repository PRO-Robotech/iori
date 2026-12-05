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
	// ObservationTimeLayout is the canonical UTC wire form for route effects.
	ObservationTimeLayout = "2006-01-02T15:04:05.000000000Z"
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

type RouteInstance struct {
	Backend                                             Backend
	Generation, Revision                                int64
	ImageDigest, RuntimeImageDigest, AppliedFingerprint string
}

func (i RouteInstance) valid() bool {
	return validBackend(i.Backend) && i.Generation > 0 && i.Revision > 0 &&
		digestPattern.MatchString(i.ImageDigest) && digestPattern.MatchString(i.RuntimeImageDigest) &&
		digestPattern.MatchString(i.AppliedFingerprint)
}

type PoolEvidence struct {
	TargetID, ComponentID, SnapshotID string
	ObservedAt                        time.Time
	Instances                         []RouteInstance
	WorkloadUID                       string    `json:",omitempty"`
	ValidFrom                         time.Time `json:",omitzero"`
	SlotEpoch                         int64     `json:",omitempty"` // Observed by the trusted workload sampler.
}

// PoolAuthority independently verifies the approved workload identities and
// current readiness of the exact selected Pods for this route and fence.
type PoolAuthority interface {
	AuthorizeRoutePool(context.Context, PoolQuery) (*PoolEvidence, error)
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

	check := func(ctx context.Context, tx pgx.Tx, key routeKey, checkTransition bool) (int64, error) {
		state, err := lockRoute(ctx, tx, key)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (state.Fence != fence || !state.Open)) {
			return 0, ErrStale
		}
		if err != nil {
			return 0, err
		}
		if len(o.config.RolloutSlots) != 0 {
			slots, err := readRolloutSlots(ctx, tx, key)
			if err != nil {
				return 0, err
			}
			if !o.matchesRollout(slots) {
				return 0, ErrConflict
			}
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
		if checkTransition {
			return 0, checkPoolTransition(action, change, state)
		}
		return 0, nil
	}
	recoverReceipt := func(cause error) (int64, error) {
		if ctx.Err() != nil {
			return 0, cause
		}
		// An identical request may have won while this one was outside the
		// lock or waiting for commit. Only read its receipt here.
		version, err := transact(ctx, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
			return check(ctx, tx, key, false)
		})
		if err != nil || version != 0 {
			return version, err
		}
		return 0, cause
	}
	version, err := transact(ctx, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		version, err := check(ctx, tx, key, true)
		if err != nil || version != 0 {
			return version, err
		}
		if o.config.PoolAuthority == nil || o.ledger.declarations == nil {
			return 0, ErrUnavailable
		}
		return 0, checkPoolObservation(ctx, tx, selection.ObservedAt)
	})
	if err != nil || version != 0 {
		return version, err
	}

	// Workload observation can block independently of the route ledger. Its
	// result is usable only if the command still passes the final locked CAS.
	query := PoolQuery{Scope: scope, Fence: fence, Selection: PoolSelection{
		InstanceIDs: slices.Clone(selection.InstanceIDs), ObservedAt: selection.ObservedAt,
	}}
	publication, cancel := context.WithDeadline(ctx, selection.ObservedAt.Add(PoolObservationLifetime))
	defer cancel()
	evidence, err := o.config.PoolAuthority.AuthorizeRoutePool(publication, query)
	if err != nil {
		return recoverReceipt(err)
	}
	if publication.Err() != nil {
		return recoverReceipt(ErrUnavailable)
	}
	change.Pool, valid = verifiedBackends(evidence, query)
	if !valid {
		return recoverReceipt(ErrUnavailable)
	}
	version, err = transact(publication, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		version, err := check(publication, tx, key, true)
		if err != nil || version != 0 {
			return version, err
		}
		if _, err := o.authorize(publication, fence, false); err != nil {
			return 0, err
		}
		return o.ledger.writePoolChange(publication, tx, key, scope, command.CommandID, intent, action, change, evidence)
	})
	if err == ErrUnavailable {
		return recoverReceipt(err)
	}
	return version, err
}

func checkPoolObservation(ctx context.Context, tx pgx.Tx, observedAt time.Time) error {
	const fresh = `SELECT pg_catalog.clock_timestamp() <@ pg_catalog.tstzrange($1, $2, '[)')`
	var current bool
	if err := tx.QueryRow(ctx, fresh, observedAt, observedAt.Add(PoolObservationLifetime)).Scan(&current); err != nil {
		return err
	}
	if !current {
		return ErrStale
	}
	return nil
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

func verifiedBackends(evidence *PoolEvidence, query PoolQuery) ([]Backend, bool) {
	ids := query.Selection.InstanceIDs
	if evidence == nil || len(evidence.Instances) != len(ids) ||
		!idPattern.MatchString(evidence.TargetID) || !idPattern.MatchString(evidence.ComponentID) ||
		!idPattern.MatchString(evidence.SnapshotID) || !evidence.ObservedAt.Equal(query.Selection.ObservedAt) || evidence.SlotEpoch < 0 {
		return nil, false
	}
	var backends []Backend
	for _, instance := range evidence.Instances {
		if !instance.valid() || instance.Generation != query.Fence.Generation || instance.Revision != query.Fence.Revision {
			return nil, false
		}
		backends = append(backends, instance.Backend)
	}
	remaining := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		remaining[id] = struct{}{}
	}
	for _, backend := range backends {
		if _, present := remaining[backend.PodUID]; !present {
			return nil, false
		}
		delete(remaining, backend.PodUID)
	}
	return canonicalPool(backends)
}
