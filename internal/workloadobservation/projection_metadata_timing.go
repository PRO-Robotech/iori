// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"log/slog"
	"time"
)

// ProjectionMetadataTiming records one request-local diagnostic. Stage names
// and log attributes come from the installed graph callsites. A nil timer
// disables collection on other observation routes.
type ProjectionMetadataTiming struct {
	started, deadline, stageStarted time.Time
	stage                           string
	samples                         [18]slog.Attr
	count                           int
}

func NewProjectionMetadataTiming(ctx context.Context) *ProjectionMetadataTiming {
	deadline, _ := ctx.Deadline()
	return &ProjectionMetadataTiming{started: time.Now(), deadline: deadline}
}

// LimitDeadline учитывает фактический срок из проверенного допуска в журнале.
func (d *ProjectionMetadataTiming) LimitDeadline(ctx context.Context) {
	if d == nil {
		return
	}
	if deadline, ok := ctx.Deadline(); ok && (d.deadline.IsZero() || deadline.Before(d.deadline)) {
		d.deadline = deadline
	}
}

// Enter starts a statically named stage and closes any previous stage.
func (d *ProjectionMetadataTiming) Enter(stage string) {
	if d == nil {
		return
	}
	now := time.Now()
	d.sample(now)
	d.stage, d.stageStarted = stage, now
}

// Log emits one bounded timing record. Dependency errors contribute only to
// the fixed outcome classification.
func (d *ProjectionMetadataTiming) Log(ctx context.Context, message string, err error, labels ...slog.Attr) {
	if d == nil {
		return
	}
	now := time.Now()
	d.sample(now)
	fields := append(labels,
		slog.String("outcome", ProjectionMetadataTimingOutcome(ctx.Err(), err)),
		slog.Int64("elapsed_ms", ProjectionMetadataMilliseconds(now.Sub(d.started))),
		slog.Int64("remaining_at_start_ms", ProjectionMetadataMilliseconds(d.deadline.Sub(d.started))),
		slog.Int64("remaining_ms", ProjectionMetadataMilliseconds(d.deadline.Sub(now))),
	)
	if d.stage != "" {
		fields = append(fields, slog.String("stage", d.stage))
	}
	fields = append(fields, d.samples[:d.count]...)
	slog.LogAttrs(context.Background(), slog.LevelInfo, message, fields...)
}

func (d *ProjectionMetadataTiming) sample(now time.Time) {
	if d.stage == "" || d.count >= len(d.samples) {
		return
	}
	d.samples[d.count] = slog.Int64(d.stage+"_ms", ProjectionMetadataMilliseconds(now.Sub(d.stageStarted)))
	d.count++
}

func ProjectionMetadataTimingOutcome(ctxErr, err error) string {
	if ctxErr == nil && err == nil {
		return "ok"
	}
	return projectionMetadataSealFailureReason(ctxErr, err)
}

func ProjectionMetadataMilliseconds(duration time.Duration) int64 {
	return min(max(0, duration), time.Minute).Milliseconds()
}
