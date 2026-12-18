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

// readWithRetry shares one deadline and attempt budget across quota and
// dependency failures. Only an enrollment read has a required subject and
// permits a 503 retry. Each exchange obtains a freshly verified credential.
func (c *Client) readWithRetry(ctx context.Context, path string, query url.Values, enrollmentSubject string) ([]byte, ResponseMeta, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	delays := [...]time.Duration{200 * time.Millisecond, 600 * time.Millisecond}
	for attempt := 0; ; attempt++ {
		raw, meta, err := c.doRequest(ctx, http.MethodGet, path, query, nil, "", nil, enrollmentSubject)
		var remote *APIError
		if err == nil || attempt == len(delays) || !errors.As(err, &remote) ||
			!remote.Retryable || remote.NextAction != "retry_same_request" {
			return raw, meta, err
		}
		retryQuota := c.retryRateLimitedReads && meta.HTTPStatus == http.StatusTooManyRequests &&
			remote.Reason == "RATE_LIMITED" && meta.RetryAfter > 0
		retryEnrollment := enrollmentSubject != "" && meta.HTTPStatus == http.StatusServiceUnavailable &&
			remote.Reason == "DEPENDENCY_UNAVAILABLE"
		if !retryQuota && !retryEnrollment {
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
