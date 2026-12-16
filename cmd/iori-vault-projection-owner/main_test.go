// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestReconcileLoopRetriesAndStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const expectedCalls = 3
	firstFailure := errors.New("projected profile is absent")
	var reports []error
	calls := 0
	err := reconcileLoop(ctx, time.Millisecond, func(call context.Context) error {
		if call != ctx {
			t.Fatal("reconciliation lost its cancellation context")
		}
		calls++
		switch calls {
		case 1:
			return firstFailure
		case expectedCalls:
			cancel()
			return call.Err()
		default:
			return nil
		}
	}, func(err error) {
		reports = append(reports, err)
	}, "", nil)
	if err != nil || calls != expectedCalls || !slices.Equal(reports, []error{firstFailure}) {
		t.Fatalf("got %d passes, reports %v, error %v", calls, reports, err)
	}
}

func TestSingleReconcileReturnsStartupFailure(t *testing.T) {
	if err := run(t.Context(), "reconcile", filepath.Join(t.TempDir(), "missing.json"), 0, ""); err == nil {
		t.Fatal("a single reconciliation lost the startup failure")
	}
}

func TestReconcileWakeupCoalescesAndKeepsPeriodicPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		const interval = 30 * time.Second
		wakeups := make(chan struct{}, 1)
		start := time.Now()
		var passes []time.Duration
		err := reconcileLoop(ctx, interval, func(context.Context) error {
			passes = append(passes, time.Since(start))
			switch len(passes) {
			case 1:
				wakeups <- struct{}{}
				go func() {
					time.Sleep(reconcileWakeupDelay / 2)
					wakeups <- struct{}{}
				}()
			case 3:
				stop()
			}
			return nil
		}, func(err error) { t.Error(err) }, "", wakeups)
		want := []time.Duration{0, reconcileWakeupDelay, reconcileWakeupDelay + interval}
		if err != nil || !slices.Equal(passes, want) {
			t.Fatalf("reconciliation starts = %v, want %v (%v)", passes, want, err)
		}
	})
}
