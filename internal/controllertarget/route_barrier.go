// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type routeTransitionBarrier struct {
	activation transitionActivation
	intent     fenceproof.TransitionIntent
	expiresAt  time.Time
}

func (a *RouteAuthority) AuthorizeRouteOpening(ctx context.Context, scope routeledger.Scope, closed routeledger.ClosedFence,
	measuredAt time.Time, submission routeledger.BarrierSubmission, ordinary *fenceproof.Verifier) (routeledger.OpeningPermit, error) {
	target, err := a.freshRouteTarget(ctx, scope, closed.Fence, false)
	if err != nil {
		return routeledger.OpeningPermit{}, err
	}
	pin, err := a.routePublishedBarrier(target.source)
	if err != nil {
		return routeledger.OpeningPermit{}, err
	}
	if pin == nil {
		return routeledger.VerifyRouteBarrier(measuredAt, scope, closed, submission, target.inventory, ordinary)
	}
	if a.transition == nil {
		return routeledger.OpeningPermit{}, routeledger.ErrUnavailable
	}
	if !measuredAt.Before(pin.expiresAt) {
		return routeledger.OpeningPermit{}, routeledger.ErrStale
	}
	verified, err := verifyPublishedTransitionBarrier(measuredAt, transitionOpeningRequest{
		target: target.source, installation: scope.InstallationID, address: scope.Address, controller: a.controller,
		activation: pin.activation, observedAt: submission.ObservedAt, proofs: submission.Proofs,
		checkpoint: transitionOpeningCheckpoint{
			target:   store.FenceTarget{Kind: "routes", TargetID: scope.TargetID},
			closedAt: closed.ClosedAt, measuredAt: measuredAt,
			matchesEvidence: func(ref string) bool { return ref == closed.EvidenceRef },
		},
	}, ordinary, a.transition)
	if err != nil {
		return routeledger.OpeningPermit{}, routeledger.ErrInvalid
	}

	// Сверяем закреплённый комплект и намерение после проверки всех подписей.
	readback, err := a.freshRouteTarget(ctx, scope, closed.Fence, false)
	if err != nil {
		return routeledger.OpeningPermit{}, err
	}
	current, err := a.routePublishedBarrier(readback.source)
	if err != nil {
		return routeledger.OpeningPermit{}, err
	}
	if current == nil || *current != *pin {
		return routeledger.OpeningPermit{}, routeledger.ErrStale
	}
	if !verified.expiresAt.Equal(pin.expiresAt) {
		return routeledger.OpeningPermit{}, routeledger.ErrInvalid
	}
	return routeledger.OpeningPermit{
		Scope: scope, Fence: closed.Fence, BarrierDigest: verified.bundleDigest, ExpiresAt: verified.expiresAt,
	}, nil
}

func (a *RouteAuthority) AuthorizeOpenRouteFence(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
	barrierDigest string) ([]store.FenceTarget, error) {
	target, err := a.freshRouteTarget(ctx, scope, fence, false)
	if err != nil {
		return nil, err
	}
	if err := a.matchRoutePublishedBarrier(target.source, barrierDigest); err != nil {
		return nil, err
	}
	return target.inventory, nil
}

func (a *RouteAuthority) matchRoutePublishedBarrier(target *ioriv1.ControllerTarget, digest string) error {
	pin, err := a.routePublishedBarrier(target)
	if err != nil {
		return err
	}
	if pin != nil && pin.activation.bundleDigest != digest {
		return routeledger.ErrStale
	}
	return nil
}

func (a *RouteAuthority) routePublishedBarrier(target *ioriv1.ControllerTarget) (*routeTransitionBarrier, error) {
	state, pin := target.GetTrustedBuildState(), target.GetActiveTrustedBuildBarrier()
	if pin == nil && state.GetTransition() == nil && !state.GetTransitionOpen() {
		return nil, nil
	}
	intent, err := publishedTransition(target, a.scope.InstallationID, a.scope.Address, a.controller)
	expires := pin.GetExpiresAt()
	if err != nil || pin == nil || len(pin.ProtoReflect().GetUnknown()) != 0 ||
		!jwsv1.ValidID(pin.GetOperationId()) || !digestPattern.MatchString(pin.GetBundleDigest()) ||
		expires == nil || expires.CheckValid() != nil || expires.AsTime().Unix() <= 0 {
		return nil, routeledger.ErrUnavailable
	}
	return &routeTransitionBarrier{
		activation: transitionActivation{operationID: pin.GetOperationId(), bundleDigest: pin.GetBundleDigest()},
		intent:     *intent,
		expiresAt:  expires.AsTime(),
	}, nil
}
