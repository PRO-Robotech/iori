// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ErrOrdinaryNoReadyInstance indicates a successful candidate list with no
// Ready, non-terminating candidate for the installed ServiceAccount.
var ErrOrdinaryNoReadyInstance = errors.New("ordinary workload observation has no ready candidate")

// NewOrdinarySampleHandler grants the pinned controller access to the
// observer's begin/finish protocol. Snapshot publication stays server-side.
func NewOrdinarySampleHandler(pin OrdinarySamplePin, callerURI string, timeout time.Duration,
	sampler *workloadobservation.SnapshotSampler, publisher *effectreadback.WorkloadPublishClient,
) (http.Handler, error) {
	if !matchesOrdinarySampler(sampler, pin) || publisher == nil {
		return nil, routeledger.ErrInvalid
	}
	return newOrdinarySampleHandler(pin, callerURI, timeout, func(ctx context.Context) (nativeSampleBracket, error) {
		return beginSnapshotBracket(ctx, sampler, publisher)
	})
}

// InstallationOrdinarySampler binds one incoming, authenticated selection to
// the resolved native Deployment, approval, and live observation authority.
type InstallationOrdinarySampler func(context.Context, OrdinarySamplePin, statusevidence.Scope) (*workloadobservation.SnapshotSampler, error)

// NewInstallationOrdinarySampleHandler limits requests to the installed
// workloads target. It creates each sampler from the active
// tenant's trusted state and stores snapshots before acknowledging a point.
func NewInstallationOrdinarySampleHandler(installation, targetID, callerURI string, timeout time.Duration,
	allowsAddress func(store.Address) bool, sampler InstallationOrdinarySampler, writer effectreadback.WorkloadSnapshotWriter,
) (http.Handler, error) {
	if !jwsv1.ValidID(installation) || !jwsv1.ValidID(targetID) ||
		allowsAddress == nil || sampler == nil || writer == nil {
		return nil, routeledger.ErrInvalid
	}
	allows := func(pin OrdinarySamplePin) bool {
		return pin.InstallationID == installation && pin.TargetID == targetID && allowsAddress(pin.Address)
	}
	return newScopedOrdinarySampleHandler(callerURI, timeout, allows,
		func(ctx context.Context, pin OrdinarySamplePin, scope statusevidence.Scope) (nativeSampleBracket, string, error) {
			active, err := sampler(ctx, pin, scope)
			if err != nil {
				return nativeSampleBracket{}, "binding", err
			}
			if !matchesOrdinarySampler(active, pin) {
				return nativeSampleBracket{}, "binding", routeledger.ErrUnavailable
			}
			window, err := active.Begin(ctx)
			if err != nil {
				return nativeSampleBracket{}, "opening_proof", err
			}
			return nativeSampleBracket{scope: window.Scope(), notBefore: window.NotBefore(), expiresAt: window.ExpiresAt(),
				instanceIDs: window.InstanceIDs(), finish: func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
					return active.FinishAndStore(ctx, window, at, writer)
				}}, "opening_proof", nil
		})
}

func matchesOrdinarySampler(sampler *workloadobservation.SnapshotSampler, pin OrdinarySamplePin) bool {
	return sampler != nil && sampler.OrdinaryDeployment != nil && sampler.Key.InstallationID == pin.InstallationID &&
		sampler.Key.Address == pin.Address && sampler.ComponentID == pin.ComponentID && sampler.EvidenceTarget == pin.TargetID
}

type ordinarySampleEntry struct {
	binding ordinarySampleBinding
	window  rolloutsampler.Window
	bracket nativeSampleBracket
	timer   *time.Timer
}

type ordinarySampleHandler struct {
	begin      func(context.Context, OrdinarySamplePin, statusevidence.Scope) (nativeSampleBracket, string, error)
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
	return newScopedOrdinarySampleHandler(callerURI, timeout, func(want OrdinarySamplePin) bool { return want == pin },
		func(ctx context.Context, _ OrdinarySamplePin, _ statusevidence.Scope) (nativeSampleBracket, string, error) {
			bracket, err := begin(ctx)
			return bracket, "opening_proof", err
		})
}

func newScopedOrdinarySampleHandler(callerURI string, timeout time.Duration, allows func(OrdinarySamplePin) bool,
	begin func(context.Context, OrdinarySamplePin, statusevidence.Scope) (nativeSampleBracket, string, error),
) (http.Handler, error) {
	s := &ordinarySampleHandler{begin: begin, windows: make(map[string]*ordinarySampleEntry)}
	return newPeerHandler(callerURI, timeout, OrdinarySamplePath, maxSampleBytes, func(ctx context.Context, raw []byte) (any, error) {
		var input ordinarySampleRequest
		if !decodeWire(raw, &input) || !input.valid() {
			return nil, routeledger.ErrInvalid
		}
		if !allows(input.Binding.pin()) {
			return nil, errForbidden
		}
		if input.WindowID == "" {
			return s.openWindow(ctx, input)
		}
		return s.finishWindow(ctx, input)
	})
}

func (s *ordinarySampleHandler) openWindow(ctx context.Context, input ordinarySampleRequest) (ordinarySampleReply, error) {
	started := time.Now()
	s.mu.Lock()
	if len(s.windows)+s.inProgress >= maxNativeSamples {
		s.mu.Unlock()
		return ordinarySampleServerFailure(ctx, "begin", "capacity", started, nil)
	}
	s.inProgress++
	s.mu.Unlock()
	defer s.complete()

	ctx = workloadobservation.WithOrdinaryProofDiagnostic(ctx)
	bracket, stage, err := s.begin(ctx, input.Binding.pin(), input.Binding.scope())
	if err != nil || ctx.Err() != nil {
		return ordinarySampleServerFailure(ctx, "begin", stage, started, err)
	}
	if bracket.scope != input.Binding.scope() || bracket.finish == nil ||
		!validNativeReadyIDs(bracket.instanceIDs, maxOrdinaryReadyInstances) {
		return ordinarySampleServerFailure(ctx, "begin", "opening_result", started, nil)
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return ordinarySampleServerFailure(ctx, "begin", "allocate_window", started, err)
	}
	window := rolloutsampler.Window{ID: id.String(), NotBefore: bracket.notBefore, ExpiresAt: bracket.expiresAt}
	s.mu.Lock()
	if ctx.Err() != nil || !validNativeSampleWindow(window, time.Now()) || s.windows[window.ID] != nil {
		s.mu.Unlock()
		return ordinarySampleServerFailure(ctx, "begin", "opening_window", started, nil)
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
	s.mu.Unlock()
	return ordinarySampleReply{Version: wireVersion, Binding: input.Binding, Window: wireNativeSampleWindow(window)}, nil
}

func (s *ordinarySampleHandler) finishWindow(ctx context.Context, input ordinarySampleRequest) (ordinarySampleReply, error) {
	started := time.Now()
	at := parseSampleTime(input.ObservedAt)
	s.mu.Lock()
	entry := s.windows[input.WindowID]
	now := time.Now()
	if entry == nil || ctx.Err() != nil || entry.binding != input.Binding ||
		!entry.window.ExpiresAt.After(now) || !validNativeSamplePoint(entry.window, at, now) {
		s.mu.Unlock()
		return ordinarySampleServerFailure(ctx, "finish", "window_rejected", started, nil)
	}
	delete(s.windows, input.WindowID)
	entry.timer.Stop()
	s.inProgress++
	s.mu.Unlock()
	defer s.complete()

	ctx, cancel := context.WithDeadline(ctx, entry.window.ExpiresAt)
	defer cancel()
	ctx = workloadobservation.WithOrdinaryProofDiagnostic(ctx)
	receipt, err := entry.bracket.finish(ctx, at)
	if err != nil || ctx.Err() != nil {
		return ordinarySampleServerFailure(ctx, "finish", "closing_proof_or_store", started, err)
	}
	if receipt.InstallationID != entry.binding.InstallationID ||
		receipt.TargetID != entry.binding.TargetID || receipt.ComponentID != entry.binding.ComponentID ||
		receipt.AssignmentGeneration != int64(entry.binding.Generation) || receipt.SpecRevision != int64(entry.binding.Revision) ||
		!receipt.ObservedAt.Equal(at) || !slices.Equal(receipt.InstanceIDs, entry.bracket.instanceIDs) {
		return ordinarySampleServerFailure(ctx, "finish", "closing_receipt", started, nil)
	}
	reply := ordinarySampleReply{Version: wireVersion, Binding: entry.binding, Window: wireNativeSampleWindow(entry.window),
		ObservedAt: input.ObservedAt, SnapshotID: receipt.SnapshotID, InstanceIDs: receipt.InstanceIDs}
	if !input.matches(reply, time.Now()) {
		return ordinarySampleServerFailure(ctx, "finish", "closing_reply", started, nil)
	}
	return reply, nil
}

func ordinarySampleServerFailure(ctx context.Context, phase, stage string, started time.Time, err error) (ordinarySampleReply, error) {
	reason, level := "unavailable", slog.LevelWarn
	proofStep, proofReason, proofElapsed := workloadobservation.OrdinaryProofDiagnostic(ctx)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded), proofReason == "deadline":
		reason = "deadline"
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled), proofReason == "canceled":
		reason, level = "canceled", slog.LevelDebug
	case errors.Is(err, ErrOrdinaryNoReadyInstance):
		reason, level = "no_ready", slog.LevelDebug
	}
	attrs := []slog.Attr{
		slog.String("phase", phase), slog.String("stage", stage), slog.String("reason", reason),
		slog.Int64("elapsed_ms", time.Since(started).Milliseconds()),
	}
	if proofStep != "" && (stage == "binding" || stage == "opening_proof" || stage == "closing_proof_or_store") {
		attrs = append(attrs, slog.String("proof_step", proofStep), slog.Int64("proof_step_ms", proofElapsed.Milliseconds()))
		if proofReason != "" {
			attrs = append(attrs, slog.String("proof_reason", proofReason))
		}
	}
	slog.LogAttrs(ctx, level, "ordinary workload sampler failed", attrs...)
	return ordinarySampleReply{}, routeledger.ErrUnavailable
}

func (s *ordinarySampleHandler) complete() {
	s.mu.Lock()
	s.inProgress--
	s.mu.Unlock()
}
