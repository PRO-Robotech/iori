// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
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
	// AllowPartial requests an exact Ready subset for a serving rollout slot.
	// Only the fence owner can opt into this check before the locked publication.
	AllowPartial bool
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
	DeclaredReplicas                  int       `json:"-"`          // From the current authoritative component declaration.
}

// PoolAuthority independently verifies the approved workload identities and
// current readiness of the exact selected Pods for this route and fence.
type PoolAuthority interface {
	AuthorizeRoutePool(context.Context, PoolQuery) (*PoolEvidence, error)
}

// VerifiedPoolWriteAuthority checks the installed open barrier and exact pool
// declaration against one freshly read current target. It runs under the
// locked route row, independently of the workload evidence reads.
type VerifiedPoolWriteAuthority interface {
	DeclarationAuthority
	AuthorizeVerifiedPoolWrite(ctx context.Context, intent DeclarationIntent, barrierDigest string) ([]store.FenceTarget, error)
}

type VerifiedPoolCommand struct {
	Selection                              PoolSelection
	RemovedAtRevision, ExpectedEdgeVersion int64
	CommandID                              string
}

// ChangeVerifiedPool publishes a verified selection on the open fence. A
// positive RemovedAtRevision restores that exact withdrawal episode.
func (o *FenceOwner) ChangeVerifiedPool(ctx context.Context, fence Fence, command VerifiedPoolCommand) (_ int64, resultErr error) {
	if err := o.validate(fence); err != nil {
		return 0, err
	}
	scope := o.config.Scope
	selection, action, intent, err := verifiedPoolIntent(scope, fence, command)
	if err != nil {
		return 0, err
	}
	ctx, timing := beginVerifiedPoolTiming(ctx, selection.ObservedAt)
	if timing != nil {
		defer func() { timing.log(resultErr) }()
	}
	change := poolChange{Fence: fence, ExpectedVersion: command.ExpectedEdgeVersion, RemovedAtRevision: command.RemovedAtRevision}
	done := timing.measure(poolStageInitialAuthorize)
	inventory, err := o.authorize(ctx, fence, false)
	done()
	if err != nil {
		return 0, err
	}

	check := func(ctx context.Context, tx pgx.Tx, key routeKey, checkTransition bool) (routeState, int64, error) {
		state, err := lockRoute(ctx, tx, key)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (state.Fence != fence || !state.Open)) {
			return routeState{}, 0, ErrStale
		}
		if err != nil {
			return routeState{}, 0, err
		}
		if len(o.config.RolloutSlots) != 0 {
			slots, err := readRolloutSlots(ctx, tx, key)
			if err != nil {
				return routeState{}, 0, err
			}
			if !o.matchesRollout(slots) {
				return routeState{}, 0, ErrConflict
			}
		}
		receipt, err := readPoolReceipt(ctx, tx, key, command.CommandID)
		if err != nil {
			return routeState{}, 0, err
		}
		if receipt.found() {
			if _, err := o.authorizeOpen(ctx, state); err != nil {
				return routeState{}, 0, err
			}
			version, err := receipt.replay(intent)
			return routeState{}, version, err
		}
		if checkTransition {
			return state, 0, checkPoolTransition(action, change, state)
		}
		return state, 0, nil
	}
	recoverReceipt := func(cause error) (int64, error) {
		if ctx.Err() != nil {
			return 0, cause
		}
		defer timing.measure(poolStageReceiptRecovery)()
		// An identical request may have won while this one was outside the
		// lock or waiting for commit. Only read its receipt here.
		version, err := transact(ctx, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
			_, version, err := check(ctx, tx, key, false)
			return version, err
		})
		if err != nil || version != 0 {
			return version, err
		}
		return 0, cause
	}
	var allowPartial bool
	done = timing.measure(poolStagePrecheck)
	version, err := transact(ctx, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		state, version, err := check(ctx, tx, key, true)
		if err != nil || version != 0 {
			return version, err
		}
		if o.config.PoolAuthority == nil || o.ledger.declarations == nil {
			return 0, ErrUnavailable
		}
		allowPartial = action == switchPool && o.hasRolloutInventory(inventory) && state.poolCommandID != nil
		return 0, checkPoolObservation(ctx, tx, selection.ObservedAt)
	})
	done()
	if err != nil || version != 0 {
		return version, err
	}

	// Workload observation can block independently of the route ledger. Its
	// result is usable only if the command still passes the final locked CAS.
	query := PoolQuery{Scope: scope, Fence: fence, AllowPartial: allowPartial, Selection: PoolSelection{
		InstanceIDs: slices.Clone(selection.InstanceIDs), ObservedAt: selection.ObservedAt,
	}}
	publication, cancel := context.WithDeadline(ctx, selection.ObservedAt.Add(PoolObservationLifetime))
	defer cancel()
	done = timing.measure(poolStageAuthority)
	evidence, err := o.config.PoolAuthority.AuthorizeRoutePool(publication, query)
	done()
	if err != nil {
		return recoverReceipt(err)
	}
	if publication.Err() != nil {
		return recoverReceipt(ErrUnavailable)
	}
	backends, valid := verifiedBackends(evidence, query)
	if !valid {
		return recoverReceipt(ErrUnavailable)
	}
	change.Pool = backends
	doneSetup := timing.measure(poolStageFinalSetup)
	var finalCallbackEnded time.Time
	version, err = transact(publication, o.ledger, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		doneSetup()
		if timing != nil {
			defer func() { finalCallbackEnded = time.Now() }()
		}
		done := timing.measure(poolStageFinalChecks)
		state, version, err := check(publication, tx, key, true)
		done()
		if err != nil || version != 0 {
			return version, err
		}
		authorizeDeclaration := o.ledger.declarations.AuthorizeRoute
		fused, supported := o.config.Authority.(VerifiedPoolWriteAuthority)
		// Only one installed authority can speak for both policies. Restrict
		// the comparison to pointers so unrelated or value implementations
		// keep the existing separate authorization path.
		if supported && reflect.ValueOf(fused).Kind() == reflect.Pointer && fused == o.ledger.declarations {
			if state.barrierDigest == nil {
				return 0, ErrStale
			}
			authorizeDeclaration = func(ctx context.Context, intent DeclarationIntent) error {
				inventory, err := fused.AuthorizeVerifiedPoolWrite(ctx, intent, *state.barrierDigest)
				if err != nil {
					return err
				}
				_, err = o.canonicalInventory(state.Fence, inventory)
				return err
			}
		} else {
			done := timing.measure(poolStageFinalOpenFence)
			_, err := o.authorizeOpen(publication, state)
			done()
			if err != nil {
				return 0, err
			}
		}
		authorize := authorizeDeclaration
		if timing != nil {
			authorize = func(ctx context.Context, intent DeclarationIntent) error {
				defer timing.measure(poolStageFinalAuthorize)()
				return authorizeDeclaration(ctx, intent)
			}
		}
		// This span includes the locked declaration authorization.
		defer timing.measure(poolStageFinalWrite)()
		return o.ledger.writePoolChange(publication, tx, key, scope, command.CommandID, intent, action, state, change, evidence, authorize)
	})
	if timing != nil {
		if finalCallbackEnded.IsZero() {
			doneSetup()
		} else {
			timing.since(poolStageFinalAfterCallback, finalCallbackEnded)
		}
	}
	if err == ErrUnavailable {
		return recoverReceipt(err)
	}
	return version, err
}

// VerifiedPoolIntentDigest binds resolution and publication to the same exact
// route, fence, CAS and canonical selection. It does not grant authority.
func VerifiedPoolIntentDigest(scope Scope, fence Fence, command VerifiedPoolCommand) (string, error) {
	_, _, intent, err := verifiedPoolIntent(scope, fence, command)
	return intent, err
}

func verifiedPoolIntent(scope Scope, fence Fence, command VerifiedPoolCommand) (PoolSelection, poolCommand, string, error) {
	selection, valid := canonicalPoolSelection(command.Selection)
	removedAt := command.RemovedAtRevision
	if !scope.Valid() || !fence.valid() || !valid || fence.Revision == 0 || command.ExpectedEdgeVersion < 1 ||
		!idPattern.MatchString(command.CommandID) || (removedAt != 0 && (removedAt < 2 || removedAt > fence.Revision)) {
		return PoolSelection{}, "", "", ErrInvalid
	}
	action := switchPool
	if removedAt != 0 {
		action = restoreRoute
	}
	intent, _, err := hashedJSON("iori/route-verified-pool-command/v1", struct {
		Scope                                  Scope
		Fence                                  Fence
		Action                                 poolCommand
		Selection                              PoolSelection
		RemovedAtRevision, ExpectedEdgeVersion int64
	}{scope, fence, action, selection, removedAt, command.ExpectedEdgeVersion})
	if err != nil {
		return PoolSelection{}, "", "", ErrInvalid
	}
	return selection, action, intent, nil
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
		evidence.DeclaredReplicas < len(ids) || evidence.DeclaredReplicas > MaxPoolInstances ||
		(!query.AllowPartial && evidence.DeclaredReplicas != len(ids)) ||
		!idPattern.MatchString(evidence.TargetID) || !idPattern.MatchString(evidence.ComponentID) ||
		!idPattern.MatchString(evidence.SnapshotID) || !evidence.ObservedAt.Equal(query.Selection.ObservedAt) || evidence.SlotEpoch < 0 {
		return nil, false
	}
	backends, valid := verifiedInstanceBackends(evidence.Instances, query.Fence)
	if !valid {
		return nil, false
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
	return backends, true
}

func verifiedInstanceBackends(instances []RouteInstance, fence Fence) ([]Backend, bool) {
	backends := make([]Backend, 0, len(instances))
	for _, instance := range instances {
		if !instance.valid() || instance.Generation != fence.Generation || instance.Revision != fence.Revision {
			return nil, false
		}
		backends = append(backends, instance.Backend)
	}
	return canonicalPool(backends)
}
