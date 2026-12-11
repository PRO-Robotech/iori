// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type projectionMetadataSealStage string

const (
	projectionSealPreEpoch       projectionMetadataSealStage = "pre-epoch"
	projectionSealVerifyOutcomes projectionMetadataSealStage = "verify-outcomes"
	projectionSealCAS            projectionMetadataSealStage = "seal-cas"
	projectionSealCurrentTarget  projectionMetadataSealStage = "current-target"
	projectionSealProfile        projectionMetadataSealStage = "profile"
	projectionSealPostEpoch      projectionMetadataSealStage = "post-epoch"
)

type projectionMetadataSealCAS string

const (
	projectionSealCASNotInvoked   projectionMetadataSealCAS = "not-invoked"
	projectionSealCASUnconfirmed  projectionMetadataSealCAS = "unconfirmed"
	projectionSealCASAcknowledged projectionMetadataSealCAS = "acknowledged"
)

type projectionMetadataSealDiagnostic struct {
	started, stageStarted time.Time
	stage                 projectionMetadataSealStage
	cas                   projectionMetadataSealCAS
}

func (d *projectionMetadataSealDiagnostic) enter(stage projectionMetadataSealStage) {
	d.stage, d.stageStarted = stage, time.Now()
}

func (d projectionMetadataSealDiagnostic) logFailure(ctx context.Context, err error) {
	if err == nil {
		return
	}
	ended := time.Now()
	deadline, _ := ctx.Deadline()
	// The journal can leave an unresolved outcome on a failed call. Only its
	// validated success reply can mark the CAS acknowledged.
	slog.Warn("Iori projection metadata seal failed",
		"stage", string(d.stage), "reason", projectionMetadataSealFailureReason(ctx.Err(), err), "seal_cas", string(d.cas),
		"elapsed_ms", projectionMetadataSealMillis(ended.Sub(d.started)),
		"stage_ms", projectionMetadataSealMillis(ended.Sub(d.stageStarted)),
		"remaining_at_start_ms", projectionMetadataSealMillis(deadline.Sub(d.started)))
}

func projectionMetadataSealFailureReason(ctxErr, err error) string {
	switch {
	case ctxErr == context.DeadlineExceeded, errors.Is(err, context.DeadlineExceeded), status.Code(err) == codes.DeadlineExceeded:
		return "deadline"
	case ctxErr == context.Canceled, errors.Is(err, context.Canceled), status.Code(err) == codes.Canceled:
		return "canceled"
	case errors.Is(err, walauthority.ErrObservationConflict):
		return "conflict"
	case errors.Is(err, walauthority.ErrObservationInvalid):
		return "invalid"
	default:
		return "unavailable"
	}
}

func projectionMetadataSealMillis(duration time.Duration) int64 {
	return min(max(0, duration), time.Minute).Milliseconds()
}
