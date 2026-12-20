// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

func TestPublisherReadinessFollowsCarrierReadback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var health publisherReadiness
		check := func(method, path string, status int) {
			t.Helper()
			response := httptest.NewRecorder()
			health.ServeHTTP(response, httptest.NewRequest(method, path, nil))
			if response.Code != status || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s returned %d, want %d", method, path, response.Code, status)
			}
		}
		attempt := 0
		blocked := make(chan struct{})
		go health.run(ctx, io.Discard, func(ctx context.Context) error {
			attempt++
			switch attempt {
			case 1, 4:
				return errors.New("carrier unavailable")
			case 3:
				select {
				case <-ctx.Done():
				case <-blocked:
				}
			}
			return ctx.Err()
		})
		synctest.Wait()
		check(http.MethodGet, "/readyz", http.StatusServiceUnavailable)
		time.Sleep(carrierRetry)
		synctest.Wait()
		check(http.MethodGet, "/readyz", http.StatusOK)
		check(http.MethodPost, "/readyz", http.StatusNotFound)
		check(http.MethodGet, "/readyz?anything=1", http.StatusNotFound)
		time.Sleep(carrierMaxAge)
		synctest.Wait()
		check(http.MethodGet, "/readyz", http.StatusServiceUnavailable)
		close(blocked)
		synctest.Wait()
		check(http.MethodGet, "/readyz", http.StatusOK)
		time.Sleep(carrierAuditPeriod)
		synctest.Wait()
		check(http.MethodGet, "/readyz", http.StatusServiceUnavailable)
	})
}
