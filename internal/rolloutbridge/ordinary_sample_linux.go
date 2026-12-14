// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// NewOrdinarySampleHandler grants the pinned controller access to the
// observer's begin/finish protocol. Snapshot publication stays server-side.
func NewOrdinarySampleHandler(pin OrdinarySamplePin, callerURI string, timeout time.Duration,
	sampler *workloadobservation.SnapshotSampler, publisher *effectreadback.WorkloadPublishClient,
) (http.Handler, error) {
	if sampler == nil || sampler.OrdinaryDeployment == nil || publisher == nil || sampler.Key.InstallationID != pin.InstallationID ||
		sampler.Key.Address != pin.Address || sampler.ComponentID != pin.ComponentID || sampler.EvidenceTarget != pin.TargetID {
		return nil, routeledger.ErrInvalid
	}
	return newOrdinarySampleHandler(pin, callerURI, timeout, func(ctx context.Context) (nativeSampleBracket, error) {
		return beginSnapshotBracket(ctx, sampler, publisher)
	})
}

type ordinarySampleEntry struct {
	binding ordinarySampleBinding
	window  rolloutsampler.Window
	bracket nativeSampleBracket
	timer   *time.Timer
}

type ordinarySampleHandler struct {
	begin      func(context.Context) (nativeSampleBracket, error)
	mu         sync.Mutex
	inProgress int
	windows    map[string]*ordinarySampleEntry
}

func newOrdinarySampleHandler(pin OrdinarySamplePin, callerURI string, timeout time.Duration,
	begin func(context.Context) (nativeSampleBracket, error),
) (http.Handler, error) {
	if !pin.valid() || begin == nil {
		return nil, routeledger.ErrInvalid
	}
	s := &ordinarySampleHandler{begin: begin, windows: make(map[string]*ordinarySampleEntry)}
	return newPeerHandler(callerURI, timeout, OrdinarySamplePath, maxSampleBytes, func(ctx context.Context, raw []byte) (any, error) {
		var input ordinarySampleRequest
		if !decodeWire(raw, &input) || !input.valid() {
			return nil, routeledger.ErrInvalid
		}
		if input.Binding.pin() != pin {
			return nil, errForbidden
		}
		if input.WindowID == "" {
			return s.openWindow(ctx, input)
		}
		return s.finishWindow(ctx, input)
	})
}

func (s *ordinarySampleHandler) openWindow(ctx context.Context, input ordinarySampleRequest) (ordinarySampleReply, error) {
	s.mu.Lock()
	if len(s.windows)+s.inProgress >= maxNativeSamples {
		s.mu.Unlock()
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	s.inProgress++
	s.mu.Unlock()
	defer s.complete()

	bracket, err := s.begin(ctx)
	if err != nil || bracket.scope != input.Binding.scope() || bracket.finish == nil ||
		!validNativeReadyIDs(bracket.instanceIDs, maxOrdinaryReadyInstances) {
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	window := rolloutsampler.Window{ID: id.String(), NotBefore: bracket.notBefore, ExpiresAt: bracket.expiresAt}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || !validNativeSampleWindow(window, time.Now()) || s.windows[window.ID] != nil {
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	entry := &ordinarySampleEntry{binding: input.Binding, window: window, bracket: bracket}
	entry.timer = time.AfterFunc(time.Until(window.ExpiresAt), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.windows[window.ID] == entry {
			delete(s.windows, window.ID)
		}
	})
	s.windows[window.ID] = entry
	return ordinarySampleReply{Version: wireVersion, Binding: input.Binding, Window: wireNativeSampleWindow(window)}, nil
}

func (s *ordinarySampleHandler) finishWindow(ctx context.Context, input ordinarySampleRequest) (ordinarySampleReply, error) {
	at := parseSampleTime(input.ObservedAt)
	s.mu.Lock()
	entry := s.windows[input.WindowID]
	now := time.Now()
	if entry == nil || ctx.Err() != nil || entry.binding != input.Binding ||
		!entry.window.ExpiresAt.After(now) || !validNativeSamplePoint(entry.window, at, now) {
		s.mu.Unlock()
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	delete(s.windows, input.WindowID)
	entry.timer.Stop()
	s.inProgress++
	s.mu.Unlock()
	defer s.complete()

	ctx, cancel := context.WithDeadline(ctx, entry.window.ExpiresAt)
	defer cancel()
	receipt, err := entry.bracket.finish(ctx, at)
	if err != nil || ctx.Err() != nil || receipt.InstallationID != entry.binding.InstallationID ||
		receipt.TargetID != entry.binding.TargetID || receipt.ComponentID != entry.binding.ComponentID ||
		receipt.AssignmentGeneration != int64(entry.binding.Generation) || receipt.SpecRevision != int64(entry.binding.Revision) ||
		!receipt.ObservedAt.Equal(at) || !slices.Equal(receipt.InstanceIDs, entry.bracket.instanceIDs) {
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	reply := ordinarySampleReply{Version: wireVersion, Binding: entry.binding, Window: wireNativeSampleWindow(entry.window),
		ObservedAt: input.ObservedAt, SnapshotID: receipt.SnapshotID, InstanceIDs: receipt.InstanceIDs}
	if !input.matches(reply, time.Now()) {
		return ordinarySampleReply{}, routeledger.ErrUnavailable
	}
	return reply, nil
}

func (s *ordinarySampleHandler) complete() {
	s.mu.Lock()
	s.inProgress--
	s.mu.Unlock()
}
