// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

func TestFirstEventsWaitForExactBindingAndAreSentOnce(t *testing.T) {
	b := routeFixture(1)
	raw := eventFixture(b)
	event, ok := parseEvent([]byte(raw))
	if !ok {
		t.Fatal("invalid test event")
	}
	now := event.timestamp.Add(time.Second)
	registry := observationregistry.New()
	received := make(chan backendRequest, 4)
	dest := backend(t, received, func(*http.Request) int { return http.StatusNoContent })
	var readErr error
	c := collectorFixture(t, dest, func() (*observationregistry.Registry, error) { return registry, readErr })
	c.clock = func() time.Time { return now }
	forged := strings.Replace(raw, b.Gateway.Name, "wrong-gateway", 1)
	requireStatus(t, c, raw+"\n"+forged, http.StatusNoContent)
	c.retryWaiting(t.Context())
	requireNoRequest(t, received)
	if len(c.waiting) != 2 || len(c.counters.entries) != 0 {
		t.Fatal("unattributed data was lost or counted prematurely")
	}
	registry = addRoute(t, registry, b, observationregistry.Tenant{AccountID: 11, ProjectID: 7})
	readErr = errors.New("projection changed")
	now = now.Add(time.Minute)
	c.retryWaiting(t.Context())
	requireNoRequest(t, received)
	readErr = nil
	c.retryWaiting(t.Context())
	c.retryWaiting(t.Context())
	got := nextRequest(t, received)
	if got.headers.Get("AccountID") != "11" || got.headers.Get("ProjectID") != "7" || strings.Count(got.body, "\n") != 1 ||
		!strings.Contains(got.body, event.timestamp.Format(time.RFC3339Nano)) || !strings.Contains(got.body, b.Address.EnvironmentID) {
		t.Fatalf("unexpected delayed log: %+v", got)
	}
	requireNoRequest(t, received)
	if len(c.waiting) != 0 || c.dropped.unbound.Load() != 1 || len(c.counters.entries) != 1 {
		t.Fatal("pending route mismatch was not dropped")
	}
	for _, cohort := range c.counters.entries {
		if cohort.counters[2] == nil || cohort.counters[2].total != 1 {
			t.Fatal("delayed event counted more or less than once")
		}
	}
	requireStatus(t, c, forged, http.StatusNoContent)
	if len(c.waiting) != 0 || c.dropped.unbound.Load() != 2 {
		t.Fatal("a mismatch with a known digest may not be queued")
	}
	requireNoRequest(t, received)
}

func TestPendingAccessExpiresAndCannotSurviveRevocation(t *testing.T) {
	b := routeFixture(1)
	raw := eventFixture(b)
	event, _ := parseEvent([]byte(raw))
	for _, name := range []string{"expired", "retired", "unavailable", "future"} {
		t.Run(name, func(t *testing.T) {
			now := event.timestamp
			registry := observationregistry.New()
			c := newCollector(func() (*observationregistry.Registry, error) { return registry, nil }, sinks{})
			c.clock = func() time.Time { return now }
			if name == "future" {
				now = now.Add(-time.Second)
			}
			requireStatus(t, c, raw, http.StatusNoContent)
			registry = addRoute(t, registry, b, observationregistry.Tenant{AccountID: 1, ProjectID: 1})
			switch name {
			case "expired":
				now = now.Add(projectionGrace)
			case "unavailable":
				now = now.Add(projectionGrace)
				registry = nil
			case "retired":
				var err error
				registry, err = registry.Revoke(b.Digest, b.HTTPRoute.UID, b.Revision)
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(c.takeWaiting()) != 0 || len(c.waiting) != 0 || len(c.counters.entries) != 0 || c.dropped.unbound.Load() != 1 {
				t.Fatal("unsafe replay or retained unresolved event")
			}
			if name == "retired" {
				requireStatus(t, c, raw, http.StatusNoContent)
				if len(c.waiting) != 0 {
					t.Fatal("a retired digest may not be queued again")
				}
			}
		})
	}
}

func TestPendingCapacityIsBoundedByRouteAndProcess(t *testing.T) {
	registry := observationregistry.New()
	c := newCollector(func() (*observationregistry.Registry, error) { return registry, nil }, sinks{})
	var now time.Time
	c.clock = func() time.Time { return now }
	for n := 1; n <= maxWaiting/maxBatchEvents+1; n++ {
		b := routeFixture(n)
		raw := eventFixture(b)
		event, ok := parseEvent([]byte(raw))
		if !ok {
			t.Fatal("invalid event")
		}
		now = event.timestamp
		requireStatus(t, c, strings.Repeat(raw+"\n", maxBatchEvents), http.StatusNoContent)
		requireStatus(t, c, raw, http.StatusNoContent)
		if len(c.waiting) != min(n*maxBatchEvents, maxWaiting) {
			t.Fatal("unexpected pending capacity")
		}
	}
	if got := c.dropped.unbound.Load(); got != maxBatchEvents+maxWaiting/maxBatchEvents+1 {
		t.Fatalf("dropped %d", got)
	}
	now = now.Add(projectionGrace)
	if len(c.takeWaiting()) != 0 || len(c.waiting) != 0 {
		t.Fatal("did not clear expired backlog")
	}
}
