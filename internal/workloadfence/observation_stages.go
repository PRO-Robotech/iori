// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import "context"

// ObservationStage marks the start of a physical fence read stage.
type ObservationStage uint8

const (
	ObservationOpeningWAL ObservationStage = iota
	ObservationKubernetes
	ObservationLateAuthority
	ObservationClosingWAL
)

type observationStageObserverKey struct{}

// WithObservationStageObserver lets the calling owner collect request-local
// stage timings. The callback is synchronous and has no bearing on the proof.
func WithObservationStageObserver(ctx context.Context, observe func(ObservationStage)) context.Context {
	return context.WithValue(ctx, observationStageObserverKey{}, observe)
}

// ObservationFailure classifies a fence refusal established by the reader.
type ObservationFailure uint8

// ObservationFailurePending marks an otherwise valid opening snapshot for an
// open fence that still has a pending command.
const ObservationFailurePending ObservationFailure = 1

type observationFailureObserverKey struct{}

// WithObservationFailureObserver reports a classified refusal synchronously.
// The callback is independent of stage timing and has no bearing on the proof.
func WithObservationFailureObserver(ctx context.Context, observe func(ObservationFailure)) context.Context {
	return context.WithValue(ctx, observationFailureObserverKey{}, observe)
}
