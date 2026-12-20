// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

func TestWorkloadBindingFeedIsReadOnlyAndInvalidatesWithItsProjection(t *testing.T) {
	c := newCollector(func() (*observationregistry.Registry, error) {
		return observationregistry.New(), nil
	}, sinks{})
	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	active := call(http.MethodGet, "/workload-bindings", "")
	if active.Code != http.StatusOK || active.Body.String() != "{\"snapshot\":{}}\n" ||
		active.Header().Get("Cache-Control") != "no-store" || active.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("empty registry projection = %d %q", active.Code, active.Body.String())
	}
	if wrong := call(http.MethodPost, "/workload-bindings", "{}"); wrong.Code != http.StatusMethodNotAllowed {
		t.Fatalf("publication over the binding read path = %d", wrong.Code)
	}
	if selected := call(http.MethodGet, "/workload-bindings?tenant=1", ""); selected.Code != http.StatusNotFound {
		t.Fatalf("caller-supplied tenant selector = %d", selected.Code)
	}
	c.read = func() (*observationregistry.Registry, error) { return nil, errors.New("projection unavailable") }
	if failed := call(http.MethodGet, "/workload-bindings", ""); failed.Code != http.StatusServiceUnavailable || failed.Body.Len() != 0 {
		t.Fatalf("unavailable registry was replaced with a snapshot: %d %q", failed.Code, failed.Body.String())
	}
}
