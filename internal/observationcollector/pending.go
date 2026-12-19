// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

// Envoy can emit the first access before kubelet has projected a newly
// verified binding. Keep only parsed, unattributed events in this Pod. Never
// send them to Victoria or increment a counter without a complete match.
const (
	projectionGrace = 2 * time.Minute
	maxWaiting      = 4 * maxBatchEvents
)

func recentEvent(now time.Time, event incomingEvent) bool {
	age := now.Sub(event.timestamp)
	return age >= 0 && age < projectionGrace
}

// Caller holds snapshotMu, also used for counter updates and registry reads.
func (c *collector) deferUnseen(now time.Time, registry *observationregistry.Registry, event incomingEvent) {
	if len(c.waiting) >= maxWaiting || !recentEvent(now, event) || !registry.UnseenDigest(event.route.digest) {
		c.dropped.unbound.Add(1)
		return
	}
	// One missing route cannot exhaust the allowance for other applications.
	perRoute := 0
	for i := range c.waiting {
		if c.waiting[i].route.digest == event.route.digest {
			perRoute++
		}
	}
	if perRoute >= maxBatchEvents {
		c.dropped.unbound.Add(1)
		return
	}
	c.waiting = append(c.waiting, event)
}

func (c *collector) retryWaiting(ctx context.Context) {
	groups := c.takeWaiting()
	if len(groups) > 0 {
		c.writeLogs(ctx, groups)
	}
}

func (c *collector) takeWaiting() map[observationregistry.Tenant]*logGroup {
	c.snapshotMu.Lock()
	defer c.snapshotMu.Unlock()
	if len(c.waiting) == 0 {
		return nil
	}
	now := c.clock()
	registry, err := c.read()
	available := err == nil && registry != nil
	batch := newDelivery()
	keep := c.waiting[:0]
	for _, event := range c.waiting {
		if !recentEvent(now, event) {
			c.dropped.unbound.Add(1)
			continue
		}
		if !available || registry.UnseenDigest(event.route.digest) {
			keep = append(keep, event)
			continue
		}
		route, ok := event.route.lookup(registry)
		if !ok {
			c.dropped.unbound.Add(1)
			continue
		}
		if len(batch.counters) == maxBatchEvents {
			keep = append(keep, event)
			continue
		}
		c.appendVerified(batch, event, route)
	}
	clear(c.waiting[len(keep):])
	c.waiting = keep
	if len(batch.counters) > 0 {
		c.dropped.metrics.Add(c.counters.record(now, registry, batch.counters))
	}
	return batch.logs
}
