// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultprojection"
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

func TestProjectionOwnerRequiresPersistentReconciliation(t *testing.T) {
	const config = "/run/iori/vault-projection-reconcile/config.json"
	if err := validateReconcileOptions("proof", config, 30*time.Second, "", nil); err == nil {
		t.Fatal("accepted a standalone Vault proof listener")
	}
	if err := validateReconcileOptions("reconcile", config, 0, "", nil); err == nil {
		t.Fatal("accepted one-shot Vault reconciliation")
	}
	if err := validateReconcileOptions("reconcile", config, 30*time.Second, "/run/iori/readiness/ready", nil); err != nil {
		t.Fatalf("rejected chart reconciliation options: %v", err)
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

func TestReconcileWakeupUsesPreviousPassCompletion(t *testing.T) {
	const initialPassDuration = 3 * time.Second
	for _, test := range []struct {
		name     string
		interval time.Duration
		wakeAt   time.Duration
		passAt   time.Duration
	}{
		{"idle wakeup", 30 * time.Second, 10 * time.Second, 10 * time.Second},
		{"wakeup during minimum delay", 30 * time.Second, reconcileWakeupDelay / 2, reconcileWakeupDelay},
		{"periodic pass before minimum delay", time.Second, 500 * time.Millisecond, time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				wakeups := make(chan struct{}, 1)
				start := time.Now()
				var passes []time.Duration
				err := reconcileLoop(ctx, test.interval, func(context.Context) error {
					passes = append(passes, time.Since(start))
					if len(passes) == 1 {
						time.Sleep(initialPassDuration)
						go func() {
							time.Sleep(test.wakeAt)
							wakeups <- struct{}{}
						}()
					} else {
						stop()
					}
					return nil
				}, func(err error) { t.Error(err) }, "", wakeups)
				want := []time.Duration{0, initialPassDuration + test.passAt}
				if err != nil || !slices.Equal(passes, want) {
					t.Fatalf("reconciliation starts = %v, want %v (%v)", passes, want, err)
				}
			})
		})
	}
}

func TestReconcileKnownSettlementRetriesOnceBeforeRegularInterval(t *testing.T) {
	const interval = 30 * time.Second
	for _, test := range []struct {
		name  string
		err   error
		delay time.Duration
	}{
		{"disabled after mutation", errors.Join(errors.New("another subject failed"), vaultprojection.ErrProjectionSettledWithoutProof), reconcileWakeupDelay},
		{"disabled without mutation", vaultprojection.ErrProjectionUnchanged, reconcileWakeupDelay},
		{"pending fence", vaultprojection.ErrProjectionPending, interval},
		{"unknown outcome", vaultprojection.ErrProjectionUnavailable, interval},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				start := time.Now()
				var passes []time.Duration
				reports := 0
				err := reconcileLoop(ctx, interval, func(context.Context) error {
					passes = append(passes, time.Since(start))
					if len(passes) == 3 {
						stop()
					}
					return test.err
				}, func(err error) {
					if err != test.err {
						t.Errorf("reported %v, want %v", err, test.err)
					}
					reports++
				}, "", nil)
				want := []time.Duration{0, test.delay, test.delay + interval}
				if err != nil || reports != 2 || !slices.Equal(passes, want) {
					t.Fatalf("passes=%v, want %v, reports=%d, loop error=%v", passes, want, reports, err)
				}
			})
		})
	}
}
