// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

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
}

var _ routeledger.DeclarationAuthority = (*RouteAuthority)(nil)

func NewRouteAuthority(scope routeledger.Scope, targets TargetReader) (*RouteAuthority, error) {
	if !scope.Valid() || targets == nil {
		return nil, routeledger.ErrInvalid
	}
	controller, account := targets.BoundController()
	if !subjectPattern.MatchString(controller) || account != scope.Address.AccountID {
		return nil, routeledger.ErrInvalid
	}
	return &RouteAuthority{scope: scope, controller: controller, targets: targets}, nil
}

func (a *RouteAuthority) AuthorizeRoute(ctx context.Context, command routeledger.DeclarationIntent) error {
	fence := command.Fence
	if a == nil || command.Scope != a.scope || fence.ControllerID != a.controller {
		return routeledger.ErrStale
	}
	if fence.Generation < 1 || fence.Revision < 1 || !digestPattern.MatchString(fence.TargetsDigest) {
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
	target, err := a.targets.GetTarget(ctx, a.scope.Address.EnvironmentID)
	if ctx.Err() != nil {
		return routeledger.ErrUnavailable
	}
	if err != nil {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.NotFound, codes.Unauthenticated:
			return routeledger.ErrStale
		default:
			return routeledger.ErrUnavailable
		}
	}
	summary := target.GetTarget()
	address := summary.GetAddress()
	if address == nil || (store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
		ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()}) != a.scope.Address {
		return routeledger.ErrUnavailable
	}
	if summary.GetMode() != "active" || target.GetPlanState() != "usable" || summary.GetGeneration() != fence.Generation ||
		summary.GetRevision() != fence.Revision || target.GetProtectedTargetsDigest() != fence.TargetsDigest {
		return routeledger.ErrStale
	}
	items := target.GetProtectedTargets()
	if len(items) > store.MaxFenceTargets {
		return routeledger.ErrUnavailable
	}
	inventory := make([]store.FenceTarget, len(items))
	for i, item := range items {
		inventory[i] = store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()}
	}
	canonical, digest, ok := store.CanonicalFenceTargets(inventory)
	if !ok || digest != fence.TargetsDigest || !slices.Equal(canonical, inventory) ||
		!slices.Contains(canonical, store.FenceTarget{Kind: "routes", TargetID: a.scope.TargetID}) {
		return routeledger.ErrUnavailable
	}
	current := target.GetCurrent()
	if current.GetRevision() != fence.Revision {
		return routeledger.ErrUnavailable
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) {
		return routeledger.ErrUnavailable
	}
	present := slices.ContainsFunc(normalized.Spec.GetComponents(), func(component *ioriv1.ComponentSpec) bool {
		ref := component.GetRoute()
		return ref.GetId() == a.scope.RouteID && ref.GetVersion() == a.scope.RouteVersion
	})
	rows := target.GetRouteRetirements()
	if len(rows) > store.MaxRouteRetirements {
		return routeledger.ErrUnavailable
	}
	var removedAt int64
	for _, row := range rows {
		ref := row.GetRef()
		revision := row.GetRemovedAtRevision()
		if !subjectPattern.MatchString(ref.GetId()) || !subjectPattern.MatchString(ref.GetVersion()) || revision < 2 || revision > fence.Revision {
			return routeledger.ErrUnavailable
		}
		if ref.GetId() == a.scope.RouteID && ref.GetVersion() == a.scope.RouteVersion {
			if removedAt != 0 || present {
				return routeledger.ErrUnavailable
			}
			removedAt = revision
		}
	}
	if command.Action == routeledger.RetireRoute && removedAt == command.RemovedAtRevision ||
		command.Action != routeledger.RetireRoute && present {
		return nil
	}
	return routeledger.ErrStale
}
