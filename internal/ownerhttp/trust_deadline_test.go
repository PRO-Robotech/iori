// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"sync"
	"testing"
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
