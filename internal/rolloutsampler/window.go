// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutsampler

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// WindowLifetime bounds the time between opening an observation bracket and
// publishing its confirmed point. Unfinished windows expire with the process.
const WindowLifetime = 15 * time.Second

const maxWindows = 8

// Window lets an external controller collect route evidence before selecting
// a single workload observation point within the native bracket.
type Window struct {
	ID        string
	NotBefore time.Time
	ExpiresAt time.Time
}

type samplingWindow struct {
	request   Request
	bracket   observationBracket
	expiresAt time.Time
}

// BeginSample records the first physical and applied-edit observations.
func (s *Sampler) BeginSample(ctx context.Context, request Request) (Window, error) {
	request, err := s.validatedRequest(request)
	if err != nil {
		return Window{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	bracket, err := s.beginObservation(ctx, request)
	if err != nil {
		return Window{}, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Window{}, ErrUnavailable
	}
	windowID := id.String()
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	now := time.Now()
	for id, window := range s.windows {
		if !now.Before(window.expiresAt) {
			delete(s.windows, id)
		}
	}
	if len(s.windows) >= maxWindows || ctx.Err() != nil {
		return Window{}, ErrUnavailable
	}
	if _, exists := s.windows[windowID]; exists {
		return Window{}, ErrUnavailable
	}
	expiresAt := bracket.notBefore.Add(WindowLifetime)
	s.windows[windowID] = samplingWindow{request: request, bracket: bracket, expiresAt: expiresAt}
	return Window{ID: windowID, NotBefore: bracket.notBefore, ExpiresAt: expiresAt.UTC()}, nil
}

// FinishSample verifies one controller-selected millisecond using an existing
// bracket and an independent runtime snapshot. Every valid finish attempt
// consumes its window, including attempts whose publication is uncertain.
func (s *Sampler) FinishSample(ctx context.Context, request Request, windowID string, at time.Time) (Observation, error) {
	return s.finishSample(ctx, request, windowID, at, "")
}

// FinishSampleFrom completes the native bracket only if the selected source
// is the independently published snapshot named by the controller.
func (s *Sampler) FinishSampleFrom(ctx context.Context, request Request, windowID string, at time.Time, sourceID string) (Observation, error) {
	if !jwsv1.ValidID(sourceID) {
		return Observation{}, ErrInvalid
	}
	return s.finishSample(ctx, request, windowID, at, sourceID)
}

func (s *Sampler) finishSample(ctx context.Context, request Request, windowID string, at time.Time, sourceID string) (Observation, error) {
	request, err := s.validatedRequest(request)
	if err != nil {
		return Observation{}, err
	}
	if at.Unix() <= 0 || at.Year() > 9999 || at.Nanosecond()%int(time.Millisecond) != 0 || windowID == "" {
		return Observation{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	window, err := s.takeWindow(ctx, request, windowID, at)
	if err != nil {
		return Observation{}, err
	}
	ctx, untilExpired := context.WithDeadline(ctx, window.expiresAt)
	defer untilExpired()
	return s.finishObservation(ctx, window.bracket, at.UTC(), window.expiresAt, sourceID)
}

func (s *Sampler) takeWindow(ctx context.Context, request Request, id string, at time.Time) (samplingWindow, error) {
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	window, exists := s.windows[id]
	if !exists {
		return samplingWindow{}, ErrUnavailable
	}
	now := time.Now()
	if !now.Before(window.expiresAt) {
		delete(s.windows, id)
		return samplingWindow{}, ErrUnavailable
	}
	if ctx.Err() != nil || at.Before(window.bracket.notBefore) || at.After(now) ||
		window.request.Fence != request.Fence || window.request.Replicas != request.Replicas ||
		!slices.Equal(window.request.ProtectedTargets, request.ProtectedTargets) {
		return samplingWindow{}, ErrUnavailable
	}
	delete(s.windows, id)
	return window, nil
}
