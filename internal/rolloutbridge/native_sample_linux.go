// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const maxNativeSamples = 8

// NewNativeObservationReconciler samples native state and publishes its
// evidence using the installed controller’s observation dependencies.
func NewNativeObservationReconciler(scope NativeSampleScope, pin [32]byte,
	sampler *workloadobservation.SnapshotSampler, publisher *effectreadback.WorkloadPublishClient,
) (controlpull.Handler, error) {
	if !validObservationProfile(scope, pin) || sampler == nil || publisher == nil || sampler.OrdinaryDeployment != nil ||
		sampler.Key.InstallationID != scope.Route.InstallationID ||
		sampler.Key.Address != scope.Route.Address || sampler.Key.TargetID != scope.SlotTargetID ||
		sampler.ComponentID != scope.ComponentID || sampler.EvidenceTarget != scope.EvidenceTargetID {
		return nil, routeledger.ErrInvalid
	}
	return newNativeObservationReconciler(scope, pin, func(ctx context.Context) (nativeSampleBracket, error) {
		return beginSnapshotBracket(ctx, sampler, publisher)
	}), nil
}

func beginSnapshotBracket(ctx context.Context, sampler *workloadobservation.SnapshotSampler,
	publisher *effectreadback.WorkloadPublishClient,
) (nativeSampleBracket, error) {
	window, err := sampler.Begin(ctx)
	if err != nil {
		return nativeSampleBracket{}, err
	}
	return nativeSampleBracket{scope: window.Scope(), notBefore: window.NotBefore(), expiresAt: window.ExpiresAt(),
		instanceIDs: window.InstanceIDs(), finish: func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
			return sampler.FinishAndPublish(ctx, window, at, publisher)
		}}, nil
}

type nativeSampleBracket struct {
	scope                statusevidence.Scope
	notBefore, expiresAt time.Time
	instanceIDs          []string
	finish               func(context.Context, time.Time) (workloadobservation.SnapshotReceipt, error)
}

type nativeSampleEntry struct {
	request nativeSampleRequest
	window  nativeSampleWindow
	bracket nativeSampleBracket
	timer   *time.Timer
}

type nativeObservationReconciler struct {
	begin      func(context.Context) (nativeSampleBracket, error)
	mu         sync.Mutex
	inProgress int
	windows    map[string]*nativeSampleEntry
}

func newNativeObservationReconciler(scope NativeSampleScope, pin [32]byte,
	begin func(context.Context) (nativeSampleBracket, error),
) controlpull.Handler {
	sampler := &nativeObservationReconciler{begin: begin, windows: make(map[string]*nativeSampleEntry)}
	return nativeObservationOperation(scope, pin).reconciler(func(ctx context.Context, request nativeSampleRequest) (nativeSampleResponse, error) {
		if request.Action == beginSample {
			return sampler.openWindow(ctx, request)
		}
		return sampler.finishWindow(ctx, request)
	})
}

func (h *nativeObservationReconciler) openWindow(ctx context.Context, request nativeSampleRequest) (nativeSampleResponse, error) {
	h.mu.Lock()
	if h.inProgress+len(h.windows) >= maxNativeSamples {
		h.mu.Unlock()
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	h.inProgress++
	h.mu.Unlock()
	defer h.complete()

	bracket, err := h.begin(ctx)
	fence := request.Binding.Fence.fence()
	active := statusevidence.Scope{Address: request.Binding.Route.scope().Address, AssignmentGeneration: fence.Generation,
		SpecRevision: fence.Revision, ProtectedTargetsDigest: fence.TargetsDigest}
	if err != nil || ctx.Err() != nil || bracket.scope != active || bracket.finish == nil ||
		!validNativeReadyIDs(bracket.instanceIDs, request.Replicas) {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	window := rolloutsampler.Window{ID: id.String(), NotBefore: bracket.notBefore, ExpiresAt: bracket.expiresAt}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.windows[window.ID]; exists || ctx.Err() != nil || !validNativeSampleWindow(window, time.Now()) {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	entry := &nativeSampleEntry{request: request, window: wireNativeSampleWindow(window), bracket: bracket}
	entry.timer = time.AfterFunc(time.Until(bracket.expiresAt), func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.windows[window.ID] == entry {
			delete(h.windows, window.ID)
		}
	})
	h.windows[window.ID] = entry
	return nativeSampleResponse{Version: wireVersion, Binding: request.Binding, Window: entry.window}, nil
}

func (h *nativeObservationReconciler) takeWindow(ctx context.Context, request nativeSampleRequest, at time.Time) *nativeSampleEntry {
	h.mu.Lock()
	defer h.mu.Unlock()
	window := h.windows[request.Window.ID]
	now := time.Now()
	if window == nil || ctx.Err() != nil || *request.Window != window.window ||
		request.Binding != window.request.Binding || request.Replicas != window.request.Replicas ||
		!slices.Equal(request.ProtectedTargets, window.request.ProtectedTargets) ||
		!now.Before(window.bracket.expiresAt) || !validNativeSamplePoint(window.window.window(), at, now) {
		return nil
	}
	window.timer.Stop()
	delete(h.windows, request.Window.ID)
	h.inProgress++
	return window
}

func (h *nativeObservationReconciler) finishWindow(ctx context.Context, request nativeSampleRequest) (nativeSampleResponse, error) {
	at := parseSampleTime(request.ObservedAt)
	entry := h.takeWindow(ctx, request, at)
	if entry == nil {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	defer h.complete()
	ctx, cancel := context.WithDeadline(ctx, entry.bracket.expiresAt)
	defer cancel()
	receipt, err := entry.bracket.finish(ctx, at)
	binding := request.Binding
	if err != nil || ctx.Err() != nil || !receipt.ObservedAt.Equal(at) ||
		receipt.InstallationID != binding.Route.InstallationID || receipt.TargetID != binding.EvidenceTargetID ||
		receipt.ComponentID != binding.ComponentID || receipt.AssignmentGeneration != int64(binding.Fence.Generation) ||
		receipt.SpecRevision != int64(binding.Fence.Revision) || !slices.Equal(receipt.InstanceIDs, entry.bracket.instanceIDs) {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	reply := nativeSampleResponse{Version: wireVersion, Binding: binding, Window: entry.window,
		ObservedAt: request.ObservedAt, InstanceIDs: receipt.InstanceIDs, SnapshotID: receipt.SnapshotID}
	if !request.matches(reply, time.Now()) {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	return reply, nil
}

func (h *nativeObservationReconciler) complete() {
	h.mu.Lock()
	h.inProgress--
	h.mu.Unlock()
}
