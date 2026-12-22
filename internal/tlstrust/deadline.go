// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package tlstrust bounds requests by the lifetime of their authenticated peers.
package tlstrust

import (
	"context"
	"sync"
	"time"
)

// Deadline bounds all requests using one generation of TLS material.
// Its zero value trusts nothing. A handshake can shorten the lifetime after
// requests have started, including requests waiting on a different channel.
type Deadline struct {
	mu     sync.Mutex
	until  time.Time
	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer
	closed bool
}

// Shorten retains the earliest observed cutoff. It cannot reopen a closed
// generation or extend a deadline already bound to a request.
func (d *Deadline) Shorten(until time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || (!d.until.IsZero() && !until.Before(d.until)) {
		return
	}
	if until.IsZero() {
		d.closeLocked()
		return
	}
	d.until = until
	if d.timer != nil {
		if delay := time.Until(until); delay > 0 {
			d.timer.Reset(delay)
		} else {
			d.closeLocked()
		}
	}
}

func (d *Deadline) Time() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.until
}

// Valid checks the cutoff synchronously even if the timer has not run yet.
func (d *Deadline) Valid() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.validLocked()
}

func (d *Deadline) validLocked() bool {
	return !d.closed && time.Now().Before(d.until) && (d.ctx == nil || d.ctx.Err() == nil)
}

// Bind preserves the caller's earlier deadline. The shared timer also cancels
// all in-flight calls if a later handshake discovers an earlier cutoff.
func (d *Deadline) Bind(parent context.Context) (context.Context, context.CancelFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx, cancel := context.WithDeadline(parent, d.until)
	if !d.validLocked() {
		cancel()
		return ctx, cancel
	}
	if d.timer == nil {
		d.ctx, d.cancel = context.WithCancel(context.Background())
		d.timer = time.AfterFunc(time.Until(d.until), d.cancel)
	}
	stop := context.AfterFunc(d.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// Close retires the generation even when certificates remain valid.
func (d *Deadline) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeLocked()
}

func (d *Deadline) closeLocked() {
	d.closed = true
	if d.timer != nil {
		d.timer.Stop()
		d.cancel()
	}
}
