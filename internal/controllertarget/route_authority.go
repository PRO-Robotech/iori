// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// RouteAuthority is bound to one route and the authenticated GetTarget reader
// of its assigned controller. A pool command cannot authorize itself.
type RouteAuthority struct {
	scope      routeledger.Scope
	controller string
	targets    TargetReader
	transition *fenceproof.TransitionVerifier
}

type routeTarget struct {
	source     *ioriv1.ControllerTarget
	inventory  []store.FenceTarget
	current    *ioriv1.SpecSnapshot
	normalized spec.Normalized
	references map[[2]string]int64
}

var _ routeledger.VerifiedPoolWriteAuthority = (*RouteAuthority)(nil)

func NewRouteAuthority(scope routeledger.Scope, targets TargetReader, transition *fenceproof.TransitionVerifier) (*RouteAuthority, error) {
	if !scope.Valid() || targets == nil {
		return nil, routeledger.ErrInvalid
	}
	controller, account := targets.BoundController()
	if !subjectPattern.MatchString(controller) || account != scope.Address.AccountID {
		return nil, routeledger.ErrInvalid
	}
	return &RouteAuthority{scope: scope, controller: controller, targets: targets, transition: transition}, nil
}

func (a *RouteAuthority) AuthorizeRoute(ctx context.Context, command routeledger.DeclarationIntent) error {
	if err := validateRouteDeclaration(command); err != nil {
		return err
	}
	target, err := a.freshRouteTarget(ctx, command.Scope, command.Fence, false)
	if err != nil {
		return err
	}
	return target.matchRouteDeclaration(command)
}

// AuthorizeVerifiedPoolWrite checks both final publication predicates against
// the same live controller target. Withdrawal keeps its own authorization.
func (a *RouteAuthority) AuthorizeVerifiedPoolWrite(ctx context.Context, command routeledger.DeclarationIntent,
	barrierDigest string,
) ([]store.FenceTarget, error) {
	if command.Action == routeledger.RetireRoute {
		return nil, routeledger.ErrInvalid
	}
	if err := validateRouteDeclaration(command); err != nil {
		return nil, err
	}
	target, err := a.freshRouteTarget(ctx, command.Scope, command.Fence, false)
	if err != nil {
		return nil, err
	}
	if err := a.matchRoutePublishedBarrier(target.source, barrierDigest); err != nil {
		return nil, err
	}
	if err := target.matchRouteDeclaration(command); err != nil {
		return nil, err
	}
	return target.inventory, nil
}

func validateRouteDeclaration(command routeledger.DeclarationIntent) error {
	fence := command.Fence
	if fence.Revision < 1 {
		return routeledger.ErrInvalid
	}
	switch command.Action {
	case routeledger.DeclareRoute:
		if command.RemovedAtRevision != 0 {
			return routeledger.ErrInvalid
		}
	case routeledger.RetireRoute, routeledger.RestoreRoute:
		if command.RemovedAtRevision < 2 || command.RemovedAtRevision > fence.Revision {
			return routeledger.ErrInvalid
		}
	default:
		return routeledger.ErrInvalid
	}
	return nil
}

func (t routeTarget) matchRouteDeclaration(command routeledger.DeclarationIntent) error {
	removedAt, found := t.references[[2]string{command.Scope.RouteID, command.Scope.RouteVersion}]
	if found && (command.Action == routeledger.RetireRoute && removedAt == command.RemovedAtRevision ||
		command.Action != routeledger.RetireRoute && removedAt == 0) {
		return nil
	}
	return routeledger.ErrStale
}

// AuthorizeRouteFence verifies the assigned controller and returns the pinned
// inventory for the exact fence. Preparing allows the owner to close admission.
func (a *RouteAuthority) AuthorizeRouteFence(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence, preparing bool) ([]store.FenceTarget, error) {
	target, err := a.freshRouteTarget(ctx, scope, fence, preparing)
	return target.inventory, err
}

func (a *RouteAuthority) freshRouteTarget(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence, preparing bool) (routeTarget, error) {
	if a == nil || a.targets == nil || scope != a.scope || fence.ControllerID != a.controller {
		return routeTarget{}, routeledger.ErrStale
	}
	if fence.Generation < 1 || fence.Revision < 0 || !digestPattern.MatchString(fence.TargetsDigest) {
		return routeTarget{}, routeledger.ErrInvalid
	}
	controller, account := a.targets.BoundController()
	if controller != fence.ControllerID || account != scope.Address.AccountID {
		return routeTarget{}, routeledger.ErrStale
	}
	target, err := a.targets.GetTarget(ctx, scope.Address.EnvironmentID)
	if ctx.Err() != nil {
		return routeTarget{}, routeledger.ErrUnavailable
	}
	if err != nil {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.NotFound, codes.Unauthenticated:
			return routeTarget{}, routeledger.ErrStale
		default:
			return routeTarget{}, routeledger.ErrUnavailable
		}
	}
	summary := target.GetTarget()
	address := summary.GetAddress()
	if address == nil || (store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()}) != scope.Address {
		return routeTarget{}, routeledger.ErrUnavailable
	}
	if (summary.GetMode() != "active" && !(preparing && summary.GetMode() == "pending_barrier")) ||
		summary.GetGeneration() != fence.Generation ||
		summary.GetRevision() != fence.Revision || target.GetProtectedTargetsDigest() != fence.TargetsDigest {
		return routeTarget{}, routeledger.ErrStale
	}
	switch target.GetPlanState() {
	case "usable":
	case "outdated":
		// The pinned owner can close admission while a replacement plan is pending.
		if !preparing {
			return routeTarget{}, routeledger.ErrStale
		}
	default:
		return routeTarget{}, routeledger.ErrUnavailable
	}
	items := target.GetProtectedTargets()
	if len(items) > store.MaxFenceTargets {
		return routeTarget{}, routeledger.ErrUnavailable
	}
	inventory := make([]store.FenceTarget, len(items))
	for i, item := range items {
		inventory[i] = store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()}
	}
	canonical, digest, ok := store.CanonicalFenceTargets(inventory)
	if !ok || digest != fence.TargetsDigest || !slices.Equal(canonical, inventory) ||
		!slices.Contains(canonical, store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}) {
		return routeTarget{}, routeledger.ErrUnavailable
	}
	result := routeTarget{source: target, inventory: canonical}
	if err := result.loadSnapshot(target, fence.Revision); err != nil {
		return routeTarget{}, err
	}
	return result, nil
}

// loadSnapshot associates current route references with zero and open
// retirement episodes with their removal revisions.
func (t *routeTarget) loadSnapshot(target *ioriv1.ControllerTarget, revision int64) error {
	current, rows := target.GetCurrent(), target.GetRouteRetirements()
	if revision == 0 {
		if target.GetTarget().Revision != nil || current != nil || len(rows) != 0 {
			return routeledger.ErrUnavailable
		}
		return nil
	}
	if current.GetRevision() != revision || len(rows) > store.MaxRouteRetirements {
		return routeledger.ErrUnavailable
	}

	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) {
		return routeledger.ErrUnavailable
	}
	references := make(map[[2]string]int64, len(normalized.Spec.GetComponents())+len(rows))
	for _, component := range normalized.Spec.GetComponents() {
		if ref := component.GetRoute(); ref != nil {
			references[[2]string{ref.GetId(), ref.GetVersion()}] = 0
		}
	}
	for _, row := range rows {
		ref := row.GetRef()
		id, version := ref.GetId(), ref.GetVersion()
		removedAt := row.GetRemovedAtRevision()
		if !subjectPattern.MatchString(id) || !subjectPattern.MatchString(version) || removedAt < 2 || removedAt > revision {
			return routeledger.ErrUnavailable
		}
		key := [2]string{id, version}
		if _, found := references[key]; found {
			return routeledger.ErrUnavailable
		}
		references[key] = removedAt
	}
	t.current, t.normalized, t.references = current, normalized, references
	return nil
}
