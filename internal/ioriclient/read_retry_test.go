// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const readQuotaFailure = `{"code":8,"message":"request rate limit exceeded","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"RATE_LIMITED","metadata":{"nextAction":"retry_same_request","retryable":"true"}}]}`

func TestWorkloadReadQuotaRetriesOnlyVerifiedGETWithinItsOriginalBudget(t *testing.T) {
	for _, tc := range []struct {
		name, after, reply                                 string
		optOut, mutation, rejectIdentity, permanent, mixed bool
		wantRequests                                       int32
		wantSuccess                                        bool
	}{
		{name: "same read and query", after: "1", wantRequests: 2, wantSuccess: true},
		{name: "credential no longer valid", after: "1", rejectIdentity: true, wantRequests: 1},
		{name: "shared retry limit for enrollment and quota", after: "1", mixed: true, permanent: true, wantRequests: 3},
		{name: "standard requests return quota error", after: "1", optOut: true, wantRequests: 1},
		{name: "never replay a write", after: "1", mutation: true, wantRequests: 1},
		{name: "no delay", wantRequests: 1},
		{name: "delay beyond budget", after: "300", wantRequests: 1},
		{name: "unverified quota", after: "1", reply: "{}", wantRequests: 1},
		{name: "non-retryable", after: "1", reply: strings.Replace(readQuotaFailure, "true", "false", 1), wantRequests: 1},
		{name: "other next action", after: "1", reply: strings.Replace(readQuotaFailure, "retry_same_request", "contact_operator", 1), wantRequests: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, verifications atomic.Int32
			method, key := http.MethodGet, ""
			if tc.mutation {
				method, key = http.MethodPost, testKey
			}
			start := time.Now()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI != envPath+"?check=unchanged" || r.Method != method || r.Header.Get("Idempotency-Key") != key {
					t.Error("request scope changed")
				}
				n := requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if n == 2 && time.Since(start) < time.Second {
					t.Error("retried before Retry-After")
				}
				if tc.mixed && n == 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					io.WriteString(w, enrollmentUnavailable)
					return
				}
				if n > 1 && !tc.permanent {
					io.WriteString(w, `{"ok":true}`)
					return
				}
				if tc.after != "" {
					w.Header().Set("Retry-After", tc.after)
				}
				w.WriteHeader(http.StatusTooManyRequests)
				if tc.reply != "" {
					io.WriteString(w, tc.reply)
				} else {
					io.WriteString(w, readQuotaFailure)
				}
			}))
			defer server.Close()
			cfg := testConfig(t, server)
			cfg.RetryRateLimitedReads = !tc.optOut
			cfg.Credentials = func(ctx context.Context) (Credential, error) {
				if verifications.Add(1) > 1 && tc.rejectIdentity {
					return Credential{}, errors.New("different caller")
				}
				return testCredential(ctx)
			}
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseIdleConnections()
			query := url.Values{"check": {"unchanged"}}
			var meta ResponseMeta
			if tc.mixed {
				_, meta, err = c.readWithRetry(t.Context(), envPath, query, readRetryPolicy{enrollmentSubject: "user:usr-test"})
			} else {
				_, meta, err = c.do(t.Context(), method, envPath, query, nil, key)
			}
			if (err == nil) != tc.wantSuccess || requests.Load() != tc.wantRequests {
				t.Fatalf("requests=%d status=%d err=%v", requests.Load(), meta.HTTPStatus, err)
			}
			if tc.rejectIdentity {
				if verifications.Load() != 2 || meta.HTTPStatus != 0 {
					t.Fatal("retry reused a previously accepted credential")
				}
			} else if verifications.Load() != requests.Load() || (!tc.wantSuccess && meta.HTTPStatus != 429) {
				t.Fatal("missing fresh verification or original quota response")
			}
		})
	}
}
