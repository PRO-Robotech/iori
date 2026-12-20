// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestFoundationReadiness(t *testing.T) {
	var health foundationHealth
	assert := func(method, path string, code int) {
		t.Helper()
		w := httptest.NewRecorder()
		health.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != code || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s status=%d", method, path, w.Code)
		}
	}
	assert(http.MethodGet, "/readyz", 503)
	ok := func(context.Context) error { return nil }
	if err := health.audit(t.Context(), ok); err != nil {
		t.Fatal(err)
	}
	assert(http.MethodGet, "/readyz", 200)
	assert(http.MethodPost, "/readyz", 404)
	assert(http.MethodGet, "/readyz?data=1", 404)
	assert(http.MethodGet, "/debug/vars", 404)
	verified := *health.lastSuccess.Load()
	if health.available(verified.Add(baoAuditFreshness)) || health.available(verified.Add(-time.Second)) {
		t.Fatal("stale result")
	}
	if err := health.audit(t.Context(), func(context.Context) error { return errors.New("drift") }); err == nil {
		t.Fatal("ignored drift")
	}
	assert(http.MethodGet, "/readyz", 503)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := health.audit(ctx, ok); !errors.Is(err, context.Canceled) {
		t.Fatal("accepted abandoned verification")
	}
	assert(http.MethodGet, "/readyz", 503)
}

func TestBaoDatabaseControllerWaitsForFoundation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var health foundationHealth
		updates := make(chan string, 1)
		done := make(chan struct{})
		var checks int
		go func() {
			defer close(done)
			runBaoConsumerController(ctx, &health, "OpenBao database controller", 5*time.Second, baoAuditTimeout, func(check context.Context) error {
				checks++
				if _, ok := check.Deadline(); !ok {
					t.Error("database attempt has no deadline")
				}
				return nil
			}, updates)
		}()
		synctest.Wait()
		if checks != 0 {
			t.Fatal("database work started before the foundation was verified")
		}
		if err := health.audit(ctx, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if checks != 1 || len(updates) != 1 {
			t.Fatal("database work did not start after verification")
		}
		if err := health.audit(ctx, func(context.Context) error { return errors.New("foundation unavailable") }); err == nil {
			t.Fatal("expected the foundation check to fail")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if checks != 1 {
			t.Fatal("database work continued without the foundation")
		}
		cancel()
		<-done
	})
}

func TestBaoBootstrapPrecedesConsumerChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		n := 0
		err := awaitBaoBootstrap(t.Context(), nil, &log, func(ctx context.Context) error {
			n++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != baoBootstrapTimeout || time.Until(deadline) <= baoAuditTimeout {
				t.Fatal("bootstrap requires its own, longer deadline")
			}
			if n < 3 {
				return errors.New("pending")
			}
			time.Sleep(baoAuditTimeout + time.Second)
			return ctx.Err()
		})
		if err != nil || n != 3 || strings.Count(log.String(), "pending: pending") != 1 {
			t.Fatalf("attempts %d, log %q, error %v", n, log.String(), err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if err := awaitBaoBootstrap(ctx, nil, &log, func(ctx context.Context) error {
			cancel()
			return ctx.Err()
		}); err != nil || ctx.Err() == nil {
			t.Fatal("bootstrap did not stop with controller context")
		}
	})
}
