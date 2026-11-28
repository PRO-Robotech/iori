// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliwait

import (
	"context"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	ErrNotReady     = errors.New("the checked Iori revision is not ready")
	ErrReadyExpired = errors.New("the Iori readiness snapshot expired before it could be used")
)

// ReadReady checks one exact revision with a single status read. A positive
// result includes the local monotonic deadline for using that observation.
func ReadReady(ctx context.Context, reader StatusReader, environmentID string, revision int64) (Result, error) {
	if reader == nil || !hyphenID(environmentID, "ien") || revision <= 0 {
		return Result{}, ErrInvalidInput
	}
	result := Result{Revision: revision}
	if err := deadlineError(ctx, time.Now()); err != nil {
		return result, err
	}
	attempt, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	started := time.Now()
	status, meta, err := reader.GetRevisionStatus(attempt, environmentID, proto.Int64(revision))
	received := time.Now()
	result.Meta = meta
	if err := deadlineError(ctx, received); err != nil {
		return result, err
	}
	if deadlineError(attempt, received) != nil {
		return result, errReadTimeout
	}
	if err != nil {
		return result, err
	}
	if !validProjection(status, environmentID, revision, nil) {
		return result, ErrInvalidStatus
	}
	now := time.Now()
	if err := deadlineError(ctx, now); err != nil {
		return result, err
	}
	result.Status = status
	if err := terminalStatus(status); err != nil {
		return result, err
	}
	if status.GetResult() != "ready" {
		return result, ErrNotReady
	}
	freshUntil := readinessDeadline(status, started, received)
	if !now.Before(freshUntil) {
		return result, ErrReadyExpired
	}
	result.FreshUntil = freshUntil
	return result, nil
}

func readinessDeadline(status *ioriv1.RevisionStatus, started, received time.Time) time.Time {
	window := status.GetFreshUntil().AsTime().Sub(status.GetEvaluatedAt().AsTime())
	elapsed := received.Sub(started)
	if window <= elapsed {
		return time.Time{}
	}
	return received.Add(window - elapsed)
}
