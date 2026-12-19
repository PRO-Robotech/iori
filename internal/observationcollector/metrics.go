// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

const (
	metricName       = "iori_gateway_http_requests_total"
	metricsInterval  = 5 * time.Second
	metricIdle       = 5 * time.Minute
	maxMetricCohorts = 4096
	serverErrorClass = 5
)

type metricKey struct {
	scope
	instance string
}

func (k metricKey) series() string {
	return metricName + "{cluster_id=" + strconv.Quote(k.ClusterID) +
		",account_id=" + strconv.Quote(k.AccountID) + ",project_id=" + strconv.Quote(k.ProjectID) +
		",application_id=" + strconv.Quote(k.ApplicationID) + ",environment_id=" + strconv.Quote(k.EnvironmentID) +
		",instance=" + strconv.Quote(k.instance)
}

type metricObservation struct {
	key         metricKey
	route       routeKey
	statusClass int
}

type counter struct {
	total        uint64
	baselineAt   int64
	baselineSent bool
}

type cohort struct {
	route    routeKey
	lastSeen time.Time
	counters [len(statusClasses)]*counter
}

// The collector locks registry reads and all updates to this store together.
type counterStore struct {
	entries    map[metricKey]*cohort
	limit      int
	lastSample int64
}

func (s *counterStore) record(now time.Time, registry *observationregistry.Registry, observations []metricObservation) uint64 {
	var discarded uint64
	for _, obs := range observations {
		entry := s.entries[obs.key]
		if entry != nil && (now.Sub(entry.lastSeen) >= metricIdle ||
			(entry.route != obs.route && !isCurrent(registry, obs.key, entry))) {
			delete(s.entries, obs.key)
			entry = nil
		}
		baseline := max(now.UnixMilli()-1, s.lastSample+1)
		if entry == nil {
			if len(s.entries) >= s.limit {
				discarded++
				continue
			}
			entry = &cohort{route: obs.route}
			entry.counters[serverErrorClass] = &counter{baselineAt: baseline}
			s.entries[obs.key] = entry
		}
		// A single authenticated Pod has one owning Gateway. An active
		// competing binding for the same exported labels must never be merged.
		if entry.route != obs.route {
			discarded++
			continue
		}
		value := entry.counters[obs.statusClass]
		if value == nil {
			value = &counter{baselineAt: baseline}
			entry.counters[obs.statusClass] = value
		}
		if value.total == math.MaxUint64 {
			discarded++
		} else {
			value.total++
		}
		entry.lastSeen = now
	}
	return discarded
}

func isCurrent(registry *observationregistry.Registry, key metricKey, entry *cohort) bool {
	route, ok := entry.route.lookup(registry)
	return ok && scopeOf(route) == key.scope
}

type metricSnapshot struct {
	body      string
	baselines []*counter
}

func (s *counterStore) snapshot(now time.Time, registry *observationregistry.Registry) metricSnapshot {
	for key, entry := range s.entries {
		if now.Sub(entry.lastSeen) >= metricIdle || (registry != nil && !isCurrent(registry, key, entry)) {
			delete(s.entries, key)
		}
	}
	if registry == nil || len(s.entries) == 0 {
		return metricSnapshot{}
	}

	// Start each observed class at zero just before its first increment. The
	// timestamp stays fixed across failures. Every snapshot has a later time.
	at := max(now.UnixMilli(), s.lastSample+2)
	s.lastSample = at
	var body strings.Builder
	body.Grow(len(s.entries) * 768)
	var baselines []*counter
	for key, entry := range s.entries {
		series := key.series()
		for class, count := range entry.counters {
			if count == nil {
				continue
			}
			name := series + `,status_class="` + statusClasses[class] + `"}`
			if !count.baselineSent {
				fmt.Fprintf(&body, "%s 0 %d\n", name, count.baselineAt)
				baselines = append(baselines, count)
			}
			fmt.Fprintf(&body, "%s %d %d\n", name, count.total, at)
		}
	}
	return metricSnapshot{body: body.String(), baselines: baselines}
}

func (s metricSnapshot) confirm() {
	for _, count := range s.baselines {
		count.baselineSent = true
	}
}

func (c *collector) runMetrics(ctx context.Context) {
	ticker := time.NewTicker(metricsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.retryWaiting(ctx)
			c.flushMetrics(ctx)
			c.reportDrops()
		}
	}
}

func (c *collector) metricSnapshot() metricSnapshot {
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()
	registry, err := c.read()
	if err != nil {
		registry = nil
	}
	return c.counters.snapshot(c.clock(), registry)
}

func (c *collector) flushMetrics(ctx context.Context) {
	snapshot := c.metricSnapshot()
	if snapshot.body == "" {
		return
	}
	if c.sinks.post(ctx, c.sinks.metricURL, "text/plain; version=0.0.4", strings.NewReader(snapshot.body), observationregistry.Tenant{}) {
		c.snapshotMu.Lock()
		snapshot.confirm()
		c.snapshotMu.Unlock()
	} else {
		slog.Warn("observation collector metrics write failed")
	}
}
