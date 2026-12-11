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
