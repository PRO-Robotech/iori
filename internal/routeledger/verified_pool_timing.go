// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

const verifiedPoolTimingLimit = 64

var verifiedPoolTimingEnabled = os.Getenv("IORI_FIXTURE_ROUTE_POOL_TIMING") == "1"
var verifiedPoolTimingSamples atomic.Uint32

type verifiedPoolStage uint8

const (
	poolStageInitialAuthorize verifiedPoolStage = iota
	poolStagePrecheck
	poolStageAuthority
	poolStageWorkloadTargetBefore
	poolStageWorkloadInstanceProfile
	poolStageWorkloadTargetAfter
	poolStageFinalSetup
	poolStageFinalChecks
	poolStageFinalOpenFence
	poolStageFinalAuthorize
	poolStageFinalWrite
	poolStageFinalAfterCallback
	poolStageReceiptRecovery
	poolStageCount
)

var verifiedPoolStageFields = [poolStageCount]string{
	"initial_authorize_us",
	"precheck_us",
	"pool_authority_us",
	"workload_target_before_us",
	"workload_instance_profile_us",
	"workload_target_after_us",
	"final_setup_us",
	"final_checks_us",
	"final_open_fence_us",
	"final_authorize_us",
	"final_write_us",
	"final_after_callback_us",
	"receipt_recovery_us",
}

type VerifiedPoolEvidenceStage uint8

const (
	VerifiedPoolTargetBeforeEvidence VerifiedPoolEvidenceStage = VerifiedPoolEvidenceStage(poolStageWorkloadTargetBefore)
	VerifiedPoolInstanceProfile      VerifiedPoolEvidenceStage = VerifiedPoolEvidenceStage(poolStageWorkloadInstanceProfile)
	VerifiedPoolTargetAfterEvidence  VerifiedPoolEvidenceStage = VerifiedPoolEvidenceStage(poolStageWorkloadTargetAfter)
)

type verifiedPoolTimingContextKey struct{}

type verifiedPoolTiming struct {
	started, observedAt time.Time
	elapsed             [poolStageCount]time.Duration
	reached             uint16
}

func beginVerifiedPoolTiming(ctx context.Context, observedAt time.Time) (context.Context, *verifiedPoolTiming) {
	if !verifiedPoolTimingEnabled || verifiedPoolTimingSamples.Load() >= verifiedPoolTimingLimit ||
		verifiedPoolTimingSamples.Add(1) > verifiedPoolTimingLimit {
		return ctx, nil
	}
	timing := &verifiedPoolTiming{started: time.Now(), observedAt: observedAt}
	return context.WithValue(ctx, verifiedPoolTimingContextKey{}, timing), timing
}

// MeasureVerifiedPoolEvidenceStage contributes only to the publication
// attempt that invoked the workload authority. Calls without a probe are inert.
func MeasureVerifiedPoolEvidenceStage(ctx context.Context, stage VerifiedPoolEvidenceStage) func() {
	timing, _ := ctx.Value(verifiedPoolTimingContextKey{}).(*verifiedPoolTiming)
	if stage < VerifiedPoolTargetBeforeEvidence || stage > VerifiedPoolTargetAfterEvidence {
		return func() {}
	}
	return timing.measure(verifiedPoolStage(stage))
}

func (t *verifiedPoolTiming) measure(stage verifiedPoolStage) func() {
	if t == nil {
		return func() {}
	}
	started := time.Now()
	return func() { t.since(stage, started) }
}

func (t *verifiedPoolTiming) since(stage verifiedPoolStage, started time.Time) {
	t.elapsed[stage] = time.Since(started)
	t.reached |= 1 << stage
}

func (t *verifiedPoolTiming) log(err error) {
	attrs := t.fields(time.Now(), err)
	// The observer runs after transaction cleanup. Logging must not delay the
	// authenticated response, and each process starts only a bounded number.
	go slog.LogAttrs(context.Background(), slog.LevelInfo, "Iori verified route pool timing", attrs...)
}

func (t *verifiedPoolTiming) fields(ended time.Time, err error) []slog.Attr {
	attrs := []slog.Attr{
		slog.String("outcome", verifiedPoolTimingOutcome(err)),
		slog.Int64("elapsed_us", ended.Sub(t.started).Microseconds()),
		slog.Int64("age_at_start_us", t.started.Sub(t.observedAt).Microseconds()),
		slog.Int64("age_at_end_us", ended.Sub(t.observedAt).Microseconds()),
		slog.Bool("window_elapsed", !ended.Before(t.observedAt.Add(PoolObservationLifetime))),
	}
	for stage, field := range verifiedPoolStageFields {
		if t.reached&(1<<stage) != 0 {
			attrs = append(attrs, slog.Int64(field, t.elapsed[stage].Microseconds()))
		}
	}
	return attrs
}

func verifiedPoolTimingOutcome(err error) string {
	switch {
	case err == nil:
		return "accepted"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrStale):
		return "stale"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrDrainRequired):
		return "drain_required"
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	default:
		return "error"
	}
}
