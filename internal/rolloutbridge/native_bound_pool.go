// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativeBoundPoolSampler observes one rollout slot through separately installed
// node-native and applied-slot authorities. Both must cover the same point,
// and only the slot-bound receipt is used to propose pool publication.
type NativeBoundPoolSampler struct {
	bound  nativeSourceBoundSampler
	native StatusSampler
}

type nativeSourceBoundSampler interface {
	BeginSample(context.Context, routeledger.Scope, string, rolloutsampler.Request) (rolloutsampler.Window, error)
	FinishSampleFrom(context.Context, routeledger.Scope, string, rolloutsampler.Request, rolloutsampler.Window, time.Time, string) (rolloutsampler.Observation, error)
}

func NewNativeBoundPoolSampler(bound nativeSourceBoundSampler, native StatusSampler) (*NativeBoundPoolSampler, error) {
	if nilOwner(bound) || nilOwner(native) {
		return nil, routeledger.ErrInvalid
	}
	return &NativeBoundPoolSampler{bound: bound, native: native}, nil
}

func (s *NativeBoundPoolSampler) Sample(ctx context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	window, err := s.begin(ctx, CoordinatedSampleRequest{Scope: scope, WorkloadTargetID: target, Sampling: request})
	if err != nil {
		return rolloutsampler.Observation{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, window.expiresAt)
	defer cancel()
	at := maxTime(window.notBefore, time.Now().UTC().Truncate(time.Millisecond)).UTC()
	if !at.Before(window.expiresAt) || !waitForObservationPoint(ctx, at) {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	result, err := window.finish(ctx, at)
	if err != nil {
		return rolloutsampler.Observation{}, err
	}
	if !time.Now().Before(at.Add(routeledger.PoolObservationLifetime)) {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	return result, nil
}

// ObserveStatus captures the route during the same native and bound brackets
// that support pool publication. Both owners consume their own window IDs.
func (s *NativeBoundPoolSampler) ObserveStatus(ctx context.Context, capture ActiveRouteCapturer,
	request CoordinatedSampleRequest) (CoordinatedObservation, error) {
	return observeRolloutStatus(ctx, capture, request, s.begin)
}

func (s *NativeBoundPoolSampler) begin(ctx context.Context, input CoordinatedSampleRequest) (statusBracket, error) {
	scope, target, request := input.Scope, input.WorkloadTargetID, input.Sampling
	targets, digest, ok := store.CanonicalFenceTargets(request.ProtectedTargets)
	if !wireSample(scope, target, request).valid() || !ok || digest != request.Fence.TargetsDigest ||
		!slices.Contains(targets, store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}) ||
		!slices.Contains(targets, store.FenceTarget{Kind: "workloads", TargetID: target}) {
		return statusBracket{}, routeledger.ErrInvalid
	}
	request.ProtectedTargets = targets

	bound, err := s.bound.BeginSample(ctx, scope, target, request)
	if err != nil {
		return statusBracket{}, err
	}
	if !validWindow(bound, time.Now()) {
		return statusBracket{}, routeledger.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, bound.ExpiresAt)
	defer cancel()

	native, err := s.native.BeginSample(ctx, scope, target, request)
	if err != nil {
		return statusBracket{}, err
	}
	now := time.Now().UTC()
	if !jwsv1.ValidID(native.ID) || !wholeMillisecond(native.NotBefore) ||
		native.NotBefore.After(now.Add(statusevidence.MaxFutureSkew)) ||
		!native.ExpiresAt.After(now) || native.ExpiresAt.After(native.NotBefore.Add(rolloutsampler.WindowLifetime)) {
		return statusBracket{}, routeledger.ErrUnavailable
	}
	expires := bound.ExpiresAt
	if native.ExpiresAt.Before(expires) {
		expires = native.ExpiresAt
	}
	notBefore := maxTime(bound.NotBefore, native.NotBefore).UTC()
	if !notBefore.Before(expires) || ctx.Err() != nil {
		return statusBracket{}, routeledger.ErrUnavailable
	}
	return statusBracket{notBefore: notBefore, expiresAt: expires,
		finish: func(ctx context.Context, at time.Time) (rolloutsampler.Observation, error) {
			return s.finish(ctx, scope, target, request, bound, native, at)
		}}, nil
}

func (s *NativeBoundPoolSampler) finish(ctx context.Context, scope routeledger.Scope, target string,
	request rolloutsampler.Request, bound, native rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
	// Finish the native bracket first. The slot-bound observer reads that
	// published receipt and proves its own physical edit still matches.
	source, err := s.native.FinishSample(ctx, scope, target, request, native, at)
	if err != nil {
		return rolloutsampler.Observation{}, err
	}
	if !validPoolObservation(source, at, request.Replicas) {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	result, err := s.bound.FinishSampleFrom(ctx, scope, target, request, bound, at, source.SnapshotID)
	if err != nil {
		return rolloutsampler.Observation{}, err
	}
	if ctx.Err() != nil || !validPoolObservation(result, at, request.Replicas) || source.SnapshotID == result.SnapshotID ||
		!slices.Equal(source.Selection.InstanceIDs, result.Selection.InstanceIDs) {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	return result, nil
}

func validPoolObservation(result rolloutsampler.Observation, at time.Time, replicas int32) bool {
	ids := result.Selection.InstanceIDs
	if !result.Selection.ObservedAt.Equal(at) || !jwsv1.ValidID(result.SnapshotID) || len(ids) > int(replicas) || len(ids) == 0 {
		return false
	}
	for i, id := range ids {
		if !jwsv1.ValidID(id) || (i > 0 && ids[i-1] >= id) {
			return false
		}
	}
	return true
}
