// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package guardtiming measures the protected Vault workload route locally.
package guardtiming

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

type Phase uint8

const (
	request Phase = iota
	OpeningAuthentication
	OpeningProof
	NativeObservation
	Challenge
	VerifyChallenge
	Authenticate
	Proof
	LiveCredential
	Observation
	Begin
	VerifyOpening
	Plan
	Profile
	OpeningFence
	ProjectionBefore
	Pod
	ProjectionAfter
	ClosingFence
	VerifyOutcomes
	Seal
	Consume
	CredentialHandoff
	OpenBao
	Response
	phaseCount
)

var phaseNames = [phaseCount]string{
	"request", "opening_authentication", "opening_proof", "native_observation", "challenge", "verify_challenge",
	"authenticate", "proof", "live_credential", "observation", "begin", "verify_opening",
	"plan", "profile", "opening_fence", "projection_before", "pod", "projection_after", "closing_fence",
	"verify_outcomes", "seal", "consume", "credential_handoff", "openbao", "response",
}

type Outcome uint8

const (
	Unavailable Outcome = iota
	OK
	InvalidRequest
	Unauthenticated
	Denied
	Replay
	Deadline
	Canceled
)

var outcomeNames = [...]string{
	"unavailable", "ok", "invalid_request", "unauthenticated", "denied", "replay", "deadline", "canceled",
}

type sample struct {
	phase                               Phase
	outcome                             Outcome
	observed                            uint32
	finished                            time.Time
	elapsed, initialBudget, finalBudget time.Duration
	phases                              [phaseCount]time.Duration
}

// Sink owns one writer and a fixed queue. A busy or blocked writer drops new
// samples without delaying workload reads or shutdown.
type Sink struct {
	queue   chan sample
	dropped atomic.Uint64
}

// NewSink starts a writer tied to the Guard's lifetime.
func NewSink(ctx context.Context, logger *slog.Logger) *Sink {
	sink := &Sink{queue: make(chan sample, 32)}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case row := <-sink.queue:
				if lost := sink.dropped.Swap(0); lost != 0 {
					logger.LogAttrs(context.Background(), slog.LevelInfo, "Iori HTTP timing samples dropped",
						slog.Uint64("count", lost), slog.Int64("reported_unix_ns", time.Now().UnixNano()))
				}
				row.log(logger)
			}
		}
	}()
	return sink
}

type requestKey struct{}

// Request is used synchronously by one Guard request and its local callbacks.
type Request struct {
	sink                            *Sink
	started, phaseStarted, deadline time.Time
	sample                          sample
}

// Start installs an optional timer in the local context. It carries no data
// from the HTTP request or its credentials.
func (s *Sink) Start(ctx context.Context) (context.Context, *Request) {
	if s == nil {
		return ctx, nil
	}
	now := time.Now()
	deadline, _ := ctx.Deadline()
	timing := &Request{sink: s, started: now, phaseStarted: now, deadline: deadline}
	return context.WithValue(ctx, requestKey{}, timing), timing
}

// Enter starts a phase on the request's existing deadline, if enabled.
func Enter(ctx context.Context, phase Phase) {
	timing, _ := ctx.Value(requestKey{}).(*Request)
	if timing == nil || phase <= timing.sample.phase || phase >= phaseCount {
		return
	}
	now := time.Now()
	timing.closePhase(now)
	timing.sample.phase, timing.phaseStarted = phase, now
	timing.deadline, _ = ctx.Deadline()
	if phase == OpeningAuthentication || (phase == Authenticate && timing.sample.observed&(1<<OpeningAuthentication) == 0) {
		timing.sample.initialBudget = timing.deadline.Sub(now)
	}
}

// Finish queues the numeric phase snapshot once the handler decides its
// response. The final budget uses the context that started the last phase.
func (t *Request) Finish(outcome Outcome) {
	if t == nil {
		return
	}
	now := time.Now()
	t.closePhase(now)
	t.sample.outcome = outcome
	t.sample.finished = now
	t.sample.elapsed = now.Sub(t.started)
	t.sample.finalBudget = t.deadline.Sub(now)
	select {
	case t.sink.queue <- t.sample:
	default:
		t.sink.dropped.Add(1)
	}
}

func (t *Request) closePhase(now time.Time) {
	phase := t.sample.phase
	t.sample.observed |= 1 << phase
	t.sample.phases[phase] = now.Sub(t.phaseStarted)
}

func (s sample) log(logger *slog.Logger) {
	fields := [7 + phaseCount]slog.Attr{
		slog.String("outcome", outcomeNames[s.outcome]),
		slog.String("phase", phaseNames[s.phase]),
		slog.Int64("finished_unix_ns", s.finished.UnixNano()),
		slog.Int64("elapsed_us", micros(s.elapsed)),
		slog.Int64("remaining_at_start_us", micros(s.initialBudget)),
		slog.Int64("remaining_us", micros(s.finalBudget)),
		slog.Int64("log_delay_us", micros(time.Since(s.finished))),
	}
	count := 7
	for phase, name := range phaseNames {
		if s.observed&(1<<phase) != 0 {
			fields[count] = slog.Int64(name+"_us", micros(s.phases[phase]))
			count++
		}
	}
	logger.LogAttrs(context.Background(), slog.LevelInfo, "Iori workload Guard timing", fields[:count]...)
}

func micros(duration time.Duration) int64 {
	return min(max(0, duration), time.Minute).Microseconds()
}
