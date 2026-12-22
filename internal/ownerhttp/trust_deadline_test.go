// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestTrustDeadlineRetainsEarliestConcurrentHandshake(t *testing.T) {
	var generation TrustDeadline
	if !generation.Time().IsZero() {
		t.Fatal("empty generation already trusted")
	}
	start := time.Now()
	var group sync.WaitGroup
	for i := range 32 {
		group.Go(func() {
			generation.Shorten(start.Add(time.Duration(31-i) * time.Minute))
			_ = generation.Time()
		})
	}
	group.Wait()
	generation.Shorten(start.Add(time.Hour))
	if !generation.Time().Equal(start) {
		t.Fatal("later handshake extended the trust cutoff")
	}
}

func TestTrustDeadlineCancelsInFlightCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var generation TrustDeadline
		empty, cancel := generation.Bind(t.Context())
		defer cancel()
		if empty.Err() == nil || generation.Valid() {
			t.Fatal("empty generation admitted a request")
		}
		start := time.Now()
		generation.Shorten(start.Add(time.Minute))
		defer generation.Close()
		shortParent, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		early, finish := generation.Bind(shortParent)
		defer finish()
		first, done := generation.Bind(t.Context())
		defer done()
		generation.Shorten(start.Add(2 * time.Second))
		second, release := generation.Bind(t.Context())
		defer release()
		generation.Shorten(start.Add(time.Hour))
		time.Sleep(time.Second)
		synctest.Wait()
		if early.Err() == nil || first.Err() != nil || second.Err() != nil || !generation.Valid() {
			t.Fatal("a shorter caller deadline affected unrelated requests")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if first.Err() == nil || second.Err() == nil || generation.Valid() {
			t.Fatal("a request survived the earliest handshake cutoff")
		}
	})
}

func TestTrustDeadlineCannotReopenAfterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var generation TrustDeadline
		generation.Shorten(time.Now().Add(time.Minute))
		first, cancel := generation.Bind(t.Context())
		defer cancel()
		generation.Close()
		generation.Close()
		generation.Shorten(time.Now().Add(time.Second))
		second, stop := generation.Bind(t.Context())
		defer stop()
		synctest.Wait()
		if generation.Valid() || first.Err() == nil || second.Err() == nil {
			t.Fatal("retired TLS material retained a request")
		}
	})
}
