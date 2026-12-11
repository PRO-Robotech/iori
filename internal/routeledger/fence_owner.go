// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

const FenceMechanism = "fenced_at_owner"

type FenceOwnerConfig struct {
	Scope          Scope
	ControllerID   string
	Authority      FenceAuthority
	PoolAuthority  PoolAuthority
	Verifier       *fenceproof.Verifier
	Signer         *fenceproof.Signer
	RolloutSlots   []DeploymentSlot
	SlotSettlement SlotSettlementAuthority
}

// FenceAuthority independently reads Iori's exact current target. Preparation
// may use a pending assignment. Opening and withdrawal require a usable active
// assignment. Implementations must not call back into the route ledger.
type FenceAuthority interface {
	AuthorizeRouteFence(ctx context.Context, scope Scope, fence Fence, preparing bool) ([]store.FenceTarget, error)
	AuthorizeRouteOpening(ctx context.Context, scope Scope, checkpoint ClosedFence, measuredAt time.Time,
		submission BarrierSubmission, ordinary *fenceproof.Verifier) (OpeningPermit, error)
	AuthorizeOpenRouteFence(ctx context.Context, scope Scope, fence Fence, barrierDigest string) ([]store.FenceTarget, error)
}

type BarrierSubmission struct {
	ObservedAt time.Time
	Proofs     []fenceproof.Proof
}

type ClosedFence struct {
	Fence       Fence
	ClosedAt    time.Time
	EvidenceRef string
}

// FenceOwner protects route control for one configured controller and scope.
// Each successor uses its own owner instance against the same route ledger.
type FenceOwner struct {
	ledger *Store
	config FenceOwnerConfig
}

func NewFenceOwner(ledger *Store, cfg FenceOwnerConfig) (*FenceOwner, error) {
	if ledger == nil || !cfg.Scope.Valid() || !idPattern.MatchString(cfg.ControllerID) ||
		cfg.Authority == nil || cfg.Verifier == nil || cfg.Signer == nil {
		return nil, ErrInvalid
	}
	if len(cfg.RolloutSlots) != 0 || cfg.SlotSettlement != nil {
		var valid bool
		cfg.RolloutSlots, valid = canonicalRolloutSlots(cfg.RolloutSlots)
		if !valid || cfg.SlotSettlement == nil || cfg.PoolAuthority == nil {
			return nil, ErrInvalid
		}
	}
	return &FenceOwner{ledger: ledger, config: cfg}, nil
}

func (o *FenceOwner) Close(ctx context.Context, fence Fence) (FenceState, error) {
	if err := o.validate(fence); err != nil {
		return FenceState{}, err
	}
	// A superseded but still authenticated controller must not hold a
	// traffic-admission lock while its requested assignment is rejected.
	if _, err := o.authorize(ctx, fence, true); err != nil {
		return FenceState{}, err
	}
	return o.ledger.closeFence(ctx, o.config.Scope, fence, func() error {
		_, err := o.authorize(ctx, fence, true)
		return err
	})
}

// MeasureClosed returns the start of the exact, currently closed checkpoint.
// A common observation time can use the first millisecond at or after ClosedAt.
func (o *FenceOwner) MeasureClosed(ctx context.Context, fence Fence) (ClosedFence, error) {
	return withCurrentFence(ctx, o, fence, true, func(_ pgx.Tx, _ routeKey, state routeState, _ []store.FenceTarget) (ClosedFence, error) {
		return o.checkpoint(state)
	})
}

func (o *FenceOwner) AttestClosed(ctx context.Context, fence Fence, observedAt time.Time) (fenceproof.Proof, error) {
	return withCurrentFence(ctx, o, fence, true, func(tx pgx.Tx, _ routeKey, state routeState, _ []store.FenceTarget) (fenceproof.Proof, error) {
		checkpoint, err := o.checkpoint(state)
		if err != nil {
			return fenceproof.Proof{}, err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
			return fenceproof.Proof{}, err
		}
		if observedAt.Before(checkpoint.ClosedAt) || observedAt.After(now) {
			return fenceproof.Proof{}, ErrStale
		}
		if !observedAt.Equal(observedAt.Truncate(time.Millisecond)) {
			return fenceproof.Proof{}, ErrInvalid
		}
		target := o.target()
		attempt := fenceproof.Attempt{
			Address: fenceproof.Address(o.config.Scope.Address), Generation: fence.Generation, Revision: fence.Revision,
			TargetsDigest: fence.TargetsDigest, RequestedAt: checkpoint.ClosedAt, ObservedAt: observedAt,
			Kind: target.Kind, TargetID: target.TargetID, Mechanism: FenceMechanism, EvidenceRef: checkpoint.EvidenceRef,
		}
		proof, err := o.config.Signer.Sign(now, attempt)
		if err != nil {
			return fenceproof.Proof{}, ErrUnavailable
		}
		return fenceproof.Proof{Target: target, Mechanism: FenceMechanism, EvidenceRef: checkpoint.EvidenceRef, Attestation: proof}, nil
	})
}

func (o *FenceOwner) Open(ctx context.Context, fence Fence, submission BarrierSubmission) (FenceState, error) {
	return withLockedRouteFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState) (FenceState, error) {
		checkpoint, err := o.checkpoint(state)
		if err != nil {
			return FenceState{}, err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
			return FenceState{}, err
		}
		if submission.ObservedAt.Before(checkpoint.ClosedAt) || submission.ObservedAt.After(now) {
			return FenceState{}, ErrStale
		}
		permit, err := o.config.Authority.AuthorizeRouteOpening(ctx, o.config.Scope, checkpoint, now, submission, o.config.Verifier)
		if err != nil {
			return FenceState{}, err
		}
		if !permit.validFor(o.config.Scope, fence) {
			return FenceState{}, ErrInvalid
		}
		return writeOpenFence(ctx, tx, key, state.FenceState, permit.BarrierDigest, permit.ExpiresAt)
	})
}

// VerifyRouteBarrier checks ordinary v1 opening evidence against the locked
// local checkpoint and the inventory authenticated by the route authority.
func VerifyRouteBarrier(now time.Time, scope Scope, checkpoint ClosedFence, submission BarrierSubmission,
	targets []store.FenceTarget, verifier *fenceproof.Verifier) (OpeningPermit, error) {
	fence := checkpoint.Fence
	expected := fenceproof.Barrier{
		Address: fenceproof.Address(scope.Address), Generation: fence.Generation, Revision: fence.Revision,
		TargetsDigest: fence.TargetsDigest, RequestedAt: checkpoint.ClosedAt, ObservedAt: submission.ObservedAt, Targets: targets,
	}
	verified, err := verifier.VerifyBarrier(now, expected, submission.Proofs)
	if err != nil {
		return OpeningPermit{}, ErrInvalid
	}
	target := store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}
	if !slices.ContainsFunc(submission.Proofs, func(proof fenceproof.Proof) bool {
		return proof.Target == target && proof.Mechanism == FenceMechanism && proof.EvidenceRef == checkpoint.EvidenceRef
	}) {
		return OpeningPermit{}, ErrInvalid
	}
	expires := verified[0].ExpiresAt
	for _, proof := range verified[1:] {
		if proof.ExpiresAt.Before(expires) {
			expires = proof.ExpiresAt
		}
	}
	proofs := slices.Clone(submission.Proofs)
	slices.SortFunc(proofs, func(a, b fenceproof.Proof) int { return store.CompareFenceTargets(a.Target, b.Target) })
	digest, _, err := hashedJSON("iori/route-opening-barrier/v1", proofs)
	if err != nil {
		return OpeningPermit{}, ErrUnavailable
	}
	return OpeningPermit{Scope: scope, Fence: fence, BarrierDigest: digest, ExpiresAt: expires}, nil
}

// ReadOpen reconciles an uncertain opening response using fresh authorization.
func (o *FenceOwner) ReadOpen(ctx context.Context, fence Fence) (FenceState, error) {
	return withOpenFence(ctx, o, fence, func(_ pgx.Tx, _ routeKey, state routeState, _ []store.FenceTarget) (FenceState, error) {
		return state.FenceState, nil
	})
}

func (o *FenceOwner) Withdraw(ctx context.Context, fence Fence, removedAtRevision, expectedVersion int64, commandID string) (int64, error) {
	if err := o.validate(fence); err != nil {
		return 0, err
	}
	return o.ledger.changePoolAuthorized(ctx, o.config.Scope, commandID, withdrawRoute, poolChange{
		Fence: fence, ExpectedVersion: expectedVersion, Pool: []Backend{}, RemovedAtRevision: removedAtRevision,
	}, func() error {
		_, err := o.authorize(ctx, fence, false)
		return err
	})
}

func (o *FenceOwner) validate(fence Fence) error {
	if !fence.valid() {
		return ErrInvalid
	}
	if fence.ControllerID != o.config.ControllerID {
		return ErrStale
	}
	return nil
}

func (o *FenceOwner) target() store.FenceTarget {
	return store.FenceTarget{Kind: "routes", TargetID: o.config.Scope.TargetID}
}

func (o *FenceOwner) authorize(ctx context.Context, fence Fence, preparing bool) ([]store.FenceTarget, error) {
	inventory, err := o.config.Authority.AuthorizeRouteFence(ctx, o.config.Scope, fence, preparing)
	if err != nil {
		return nil, err
	}
	return o.canonicalInventory(fence, inventory)
}

func (o *FenceOwner) authorizeOpen(ctx context.Context, state routeState) ([]store.FenceTarget, error) {
	if !state.Open || state.barrierDigest == nil {
		return nil, ErrStale
	}
	inventory, err := o.config.Authority.AuthorizeOpenRouteFence(ctx, o.config.Scope, state.Fence, *state.barrierDigest)
	if err != nil {
		return nil, err
	}
	return o.canonicalInventory(state.Fence, inventory)
}

func (o *FenceOwner) canonicalInventory(fence Fence, inventory []store.FenceTarget) ([]store.FenceTarget, error) {
	targets, digest, valid := store.CanonicalFenceTargets(inventory)
	if !valid || digest != fence.TargetsDigest || !slices.Contains(targets, o.target()) {
		return nil, ErrStale
	}
	return targets, nil
}

func (o *FenceOwner) checkpoint(state routeState) (ClosedFence, error) {
	if state.Open || state.closedAt == nil {
		return ClosedFence{}, ErrStale
	}
	closedAt := state.closedAt.UTC()
	digest, _, err := hashedJSON("iori/route-closed-fence/v1", struct {
		Scope    Scope
		Fence    Fence
		ClosedAt time.Time
	}{o.config.Scope, state.Fence, closedAt})
	if err != nil {
		return ClosedFence{}, ErrUnavailable
	}
	return ClosedFence{Fence: state.Fence, ClosedAt: closedAt, EvidenceRef: "fence-" + strings.TrimPrefix(digest, "sha256:")}, nil
}

func withCurrentFence[T any](ctx context.Context, o *FenceOwner, fence Fence, preparing bool,
	apply func(pgx.Tx, routeKey, routeState, []store.FenceTarget) (T, error)) (T, error) {
	return withLockedRouteFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState) (T, error) {
		var zero T
		targets, err := o.authorize(ctx, fence, preparing)
		if err != nil {
			return zero, err
		}
		return apply(tx, key, state, targets)
	})
}

func withOpenFence[T any](ctx context.Context, o *FenceOwner, fence Fence,
	apply func(pgx.Tx, routeKey, routeState, []store.FenceTarget) (T, error)) (T, error) {
	return withLockedRouteFence(ctx, o, fence, func(tx pgx.Tx, key routeKey, state routeState) (T, error) {
		var zero T
		targets, err := o.authorizeOpen(ctx, state)
		if err != nil {
			return zero, err
		}
		return apply(tx, key, state, targets)
	})
}

func withLockedRouteFence[T any](ctx context.Context, o *FenceOwner, fence Fence,
	apply func(pgx.Tx, routeKey, routeState) (T, error)) (T, error) {
	var zero T
	if err := o.validate(fence); err != nil {
		return zero, err
	}
	return transact(ctx, o.ledger, o.config.Scope, func(tx pgx.Tx, key routeKey) (T, error) {
		state, err := lockRoute(ctx, tx, key)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && state.Fence != fence) {
			return zero, ErrStale
		}
		if err != nil {
			return zero, err
		}
		return apply(tx, key, state)
	})
}
