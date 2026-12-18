// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type managedHTTPSReadRetryKey struct{}

const managedHTTPSReadRetryLimit = 2

// WithManagedHTTPSReadRetries opts the guarded managed HTTPS attempt into
// bounded quota retries for GetTarget on exactly the supplied Environment.
// The caller must supply a deadline for the attempt.
func WithManagedHTTPSReadRetries(ctx context.Context, environmentID string) context.Context {
	return context.WithValue(ctx, managedHTTPSReadRetryKey{}, environmentID)
}

func (c *Client) readTarget(ctx context.Context, request *ioriv1.GetTargetRequest, retry bool) (*ioriv1.ControllerTarget, error) {
	target, err := c.targets.GetTarget(ctx, request)
	if !retry {
		return target, err
	}
	deadline, bounded := ctx.Deadline()
	for retries := 0; bounded && err != nil && retries < managedHTTPSReadRetryLimit; retries++ {
		delay := managedHTTPSReadRetryDelay(err)
		if delay <= 0 || delay >= time.Until(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target, err = c.targets.GetTarget(ctx, request)
	}
	return target, err
}

func managedHTTPSReadRetryDelay(err error) time.Duration {
	failure, ok := status.FromError(err)
	if !ok || failure.Code() != codes.ResourceExhausted {
		return 0
	}
	details := failure.Details()
	if len(details) != 2 {
		return 0
	}
	var reason *errdetails.ErrorInfo
	var retry *errdetails.RetryInfo
	for _, detail := range details {
		switch detail := detail.(type) {
		case *errdetails.ErrorInfo:
			reason = detail
		case *errdetails.RetryInfo:
			retry = detail
		}
	}
	metadata := reason.GetMetadata()
	if reason.GetDomain() != apierror.Domain || reason.GetReason() != "RATE_LIMITED" ||
		metadata["retryable"] != "true" || metadata["nextAction"] != "retry_same_request" {
		return 0
	}
	delay := retry.GetRetryDelay()
	if delay.CheckValid() != nil {
		return 0
	}
	wait := delay.AsDuration()
	if wait <= 0 || wait > apierror.MaxRetryDelay {
		return 0
	}
	return wait
}
