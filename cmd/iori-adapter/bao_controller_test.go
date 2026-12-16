// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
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
