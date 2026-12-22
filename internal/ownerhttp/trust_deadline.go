// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"sync/atomic"
	"time"
)

// TrustDeadline is shared by the channels of a single TLS material generation.
// Concurrent handshakes can shorten its lifetime, never extend it. Replacing
// a generation requires a new deadline, even when just one peer was rotated.
type TrustDeadline struct {
	until atomic.Pointer[time.Time]
}

// Shorten records the earliest certificate or trust cutoff observed so far.
func (d *TrustDeadline) Shorten(until time.Time) {
	for old := d.until.Load(); old == nil || until.Before(*old); old = d.until.Load() {
		if d.until.CompareAndSwap(old, &until) {
			return
		}
	}
}

// Time returns the zero time before a deadline has been established.
func (d *TrustDeadline) Time() time.Time {
	if until := d.until.Load(); until != nil {
		return *until
	}
	return time.Time{}
}
