// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package cliwait waits for one pinned revision through authenticated status reads.
package cliwait

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	DefaultTimeout      = 10 * time.Minute
	DefaultPollInterval = 2 * time.Second
	requestTimeout      = 15 * time.Second
	maxRetryBackoff     = 30 * time.Second
	maxRetryAfter       = 5 * time.Minute
	maxTransientRetries = 5
)

var (
	ErrInvalidInput  = errors.New("invalid Iori wait options or target")
	ErrInvalidStatus = errors.New("Iori returned an inconsistent revision status")
	ErrSpecAbsent    = errors.New("the environment has no revision to watch")
	ErrAttemptFailed = errors.New("the revision reported a terminal failure")
	ErrSuperseded    = errors.New("the revision was superseded")
	errReadTimeout   = errors.New("Iori status request timed out")
)

// StatusReader is the read-only part of the authenticated Iori client used by Wait.
type StatusReader interface {
	GetRevisionStatus(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error)
}

// Condition selects the fresh revision outcome to wait for.
type Condition uint8

const (
	Ready Condition = iota
	Suspended
	Converged
)

type Options struct {
	Timeout         time.Duration
	PollInterval    time.Duration
	ExpectedAddress *ioriv1.EnvironmentAddress
	Condition       Condition
	// OnStatus receives an independent copy of each accepted intermediate status.
	// It runs synchronously and should return promptly.
	OnStatus func(Result)
}

type Result struct {
	Revision int64
	Status   *ioriv1.RevisionStatus
	// Meta belongs to Status when present, or to the last terminal read failure.
	Meta ioriclient.ResponseMeta
	// FreshUntil is a local monotonic deadline, set only on successful readiness.
	FreshUntil time.Time
}

// Wait pins revision when supplied, or pins the first validated current revision.
// For status or timeout errors Result retains the target and the last accepted
// status, when that status is still available to the caller.
func Wait(ctx context.Context, reader StatusReader, environmentID string, revision *int64, options Options) (Result, error) {
	if reader == nil || !hyphenID(environmentID, "ien") || (revision != nil && *revision <= 0) ||
		options.Timeout < 0 || options.PollInterval < 0 || options.Condition > Converged ||
		(options.ExpectedAddress != nil && !completeAddress(options.ExpectedAddress, environmentID)) {
		return Result{}, ErrInvalidInput
	}
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.PollInterval == 0 {
		options.PollInterval = DefaultPollInterval
	}
	var result Result
	if revision != nil {
		result.Revision = *revision
	}
	address := proto.CloneOf(options.ExpectedAddress)
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	var retries int
	for {
		if err := deadlineError(ctx, time.Now()); err != nil {
			return result, err
		}
		var requestRevision *int64
		if result.Revision > 0 {
			requestRevision = proto.Int64(result.Revision)
		}
		attempt, cancelAttempt := context.WithTimeout(ctx, requestTimeout)
		started := time.Now()
		status, meta, err := reader.GetRevisionStatus(attempt, environmentID, requestRevision)
		received := time.Now()
		requestErr := deadlineError(attempt, received)
		cancelAttempt()
		if err := deadlineError(ctx, received); err != nil {
			return result, err
		}
		if requestErr != nil {
			err = requestErr
		}
		if err != nil {
			if !transient(err) || retries == maxTransientRetries {
				if errors.Is(err, context.DeadlineExceeded) {
					err = errReadTimeout
				}
				return failedRead(result, meta, err), err
			}
			delay := retryDelay(options.PollInterval, retries, meta.RetryAfter)
			retries++
			if err := delayNextRead(ctx, delay); err != nil {
				return result, err
			}
			continue
		}
		retries = 0
		if !validProjection(status, environmentID, result.Revision, address) {
			return Result{Revision: result.Revision, Meta: meta}, ErrInvalidStatus
		}
		if err := deadlineError(ctx, time.Now()); err != nil {
			return result, err
		}
		if address == nil {
			address = proto.CloneOf(status.GetAddress())
		}
		result.Revision = status.GetRevision()
		if options.Condition.matches(status.GetResult()) {
			freshUntil := readinessDeadline(status, started, received)
			now := time.Now()
			if err := deadlineError(ctx, now); err != nil {
				return result, err
			}
			if now.Before(freshUntil) {
				return Result{Revision: result.Revision, Status: status, Meta: meta, FreshUntil: freshUntil}, nil
			}
		} else {
			result.Status, result.Meta = status, meta
			if err := terminalStatus(status); err != nil {
				return result, err
			}
			if options.OnStatus != nil {
				notice := result
				notice.Status = proto.CloneOf(result.Status)
				options.OnStatus(notice)
			}
		}
		if err := delayNextRead(ctx, options.PollInterval); err != nil {
			return result, err
		}
	}
}

func (c Condition) matches(result string) bool {
	return result == "ready" && c != Suspended || result == "suspended" && c != Ready
}

func deadlineError(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !now.Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func delayNextRead(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return deadlineError(ctx, time.Now())
	}
}

func transient(err error) bool {
	var remote *ioriclient.APIError
	if errors.As(err, &remote) {
		return remote.Retryable && (remote.HTTPStatus == http.StatusTooManyRequests && remote.Code == codes.ResourceExhausted && remote.Reason == "RATE_LIMITED" ||
			remote.HTTPStatus == http.StatusServiceUnavailable && remote.Code == codes.Unavailable && remote.Reason == "DEPENDENCY_UNAVAILABLE")
	}
	return errors.Is(err, context.DeadlineExceeded) ||
		(ioriclient.ExitCode(err) == 10 && !errors.Is(err, ioriclient.ErrAmbiguous))
}

func retryDelay(interval time.Duration, previousRetries int, retryAfter time.Duration) time.Duration {
	delay := min(interval, maxRetryBackoff)
	for range previousRetries {
		delay = min(2*delay, maxRetryBackoff)
	}
	if jitter := delay / 4; jitter > 0 {
		delay = min(delay+rand.N(jitter), maxRetryBackoff)
	}
	if retryAfter <= maxRetryAfter {
		delay = max(delay, retryAfter)
	}
	return delay
}

func failedRead(result Result, meta ioriclient.ResponseMeta, err error) Result {
	// Closed access cannot authorize a status reported by a previous request.
	switch ioriclient.ExitCode(err) {
	case 1, 2, 3, 4, 5:
		result.Status = nil
	}
	if result.Status == nil {
		result.Meta = meta
	}
	return result
}

// ExitCode maps wait outcomes and underlying transport errors onto CLI exits.
func ExitCode(err error) int {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return 2
	case errors.Is(err, ErrAttemptFailed):
		return 7
	case errors.Is(err, ErrSuperseded):
		return 8
	case errors.Is(err, errReadTimeout):
		return 10
	default:
		return ioriclient.ExitCode(err)
	}
}
