// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

type readRetryPolicy struct {
	enrollmentSubject string
	vaultMetadata     bool
	preference        string
}

// readWithRetry shares one deadline and attempt budget across quota and
// dependency failures. Only an enrollment read or an actor-bound Vault
// metadata GET can retry a 503. Never replay a request carrying Vault credentials.
func (c *Client) readWithRetry(ctx context.Context, path string, query url.Values, policy readRetryPolicy) ([]byte, ResponseMeta, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	delays := [...]time.Duration{200 * time.Millisecond, 600 * time.Millisecond}
	for attempt := 0; ; attempt++ {
		raw, meta, err := c.doRequestWithPreference(ctx, http.MethodGet, path, query, nil, "", nil, policy.enrollmentSubject, policy.preference)
		var remote *APIError
		if err == nil || attempt == len(delays) || !errors.As(err, &remote) ||
			!remote.Retryable || remote.NextAction != "retry_same_request" {
			return raw, meta, err
		}
		retryQuota := c.retryRateLimitedReads && meta.HTTPStatus == http.StatusTooManyRequests &&
			remote.Reason == "RATE_LIMITED" && meta.RetryAfter > 0
		retryDependency := (policy.enrollmentSubject != "" || (policy.vaultMetadata && c.retryRateLimitedReads)) &&
			meta.HTTPStatus == http.StatusServiceUnavailable &&
			remote.Reason == "DEPENDENCY_UNAVAILABLE"
		if !retryQuota && !retryDependency {
			return nil, meta, err
		}
		wait := max(delays[attempt], meta.RetryAfter)
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
			return nil, meta, err
		}
		select {
		case <-ctx.Done():
			return nil, meta, transportError(ctx.Err(), false)
		case <-time.After(wait):
		}
	}
}
