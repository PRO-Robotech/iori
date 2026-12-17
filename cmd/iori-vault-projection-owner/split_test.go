// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestHumanWakeupRunsIndependentlyOfBlockedWorkload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		wakeups := make(chan struct{}, 1)
		wake := func() {
			select {
			case wakeups <- struct{}{}:
			default:
			}
		}
		workloadStarted := make(chan struct{}, 2)
		workloadStopped := make(chan struct{})
		humanStarted := make(chan time.Duration, 10)
		releaseHuman := make(chan struct{})
		done := make(chan error, 1)
		start := time.Now()
		humanCalls := 0
		go func() {
			done <- reconcileSplit(ctx, 30*time.Second, func(ctx context.Context) error {
				workloadStarted <- struct{}{}
				<-ctx.Done()
				close(workloadStopped)
				return ctx.Err()
			}, func(ctx context.Context) error {
				humanCalls++
				humanStarted <- time.Since(start)
				if humanCalls == 2 {
					select {
					case <-releaseHuman:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			}, func(err error) { t.Error(err) }, "", wakeups)
		}()
		<-workloadStarted
		if elapsed := <-humanStarted; elapsed != 0 {
			t.Fatalf("cold human pass started after %v", elapsed)
		}
		synctest.Wait()
		wake()
		if elapsed := <-humanStarted; elapsed != reconcileWakeupDelay {
			t.Fatalf("wakeup pass started after %v, want %v", elapsed, reconcileWakeupDelay)
		}
		for range 8 {
			wake()
		}
		time.Sleep(3 * reconcileWakeupDelay)
		synctest.Wait()
		select {
		case <-humanStarted:
			t.Fatal("a second human writer started before the active pass finished")
		case <-workloadStarted:
			t.Fatal("a second workload writer started while discovery was blocked")
		default:
		}
		close(releaseHuman)
		if elapsed := <-humanStarted; elapsed != 5*reconcileWakeupDelay {
			t.Fatalf("coalesced human pass started after %v, want %v", elapsed, 5*reconcileWakeupDelay)
		}
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		select {
		case <-workloadStopped:
		default:
			t.Fatal("the controller stopped before the workload writer canceled")
		}
	})
}

func TestSplitReadinessUsesTheOlderCompletedPassAndExpiresDuringDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		marker := filepath.Join(t.TempDir(), "reconcile.ready")
		if err := updateReadiness(marker, nil); err != nil {
			t.Fatal(err)
		}
		humans, workloads := make(chan error), make(chan error)
		done := make(chan error, 1)
		start := time.Now()
		go func() {
			done <- reconcileSplit(ctx, 30*time.Second, waitForPassResult(workloads), waitForPassResult(humans),
				func(err error) { t.Error(err) }, marker, nil)
		}()
		synctest.Wait()
		requireSplitMarker(t, marker, time.Time{})
		humans <- nil
		synctest.Wait()
		requireSplitMarker(t, marker, time.Time{})
		time.Sleep(time.Second)
		workloadSuccess := time.Now()
		workloads <- nil
		synctest.Wait()
		requireSplitMarker(t, marker, start)
		requireProbe(t, marker, 1, "--max-age", "1s")

		time.Sleep(59 * time.Second)
		humans <- nil
		synctest.Wait()
		requireSplitMarker(t, marker, workloadSuccess)
		time.Sleep(time.Until(workloadSuccess.Add(maxReconcileAge)))
		synctest.Wait()
		requireSplitMarker(t, marker, time.Time{})

		fresh := time.Now()
		humans <- nil
		synctest.Wait()
		requireSplitMarker(t, marker, time.Time{})
		workloads <- nil
		synctest.Wait()
		requireSplitMarker(t, marker, fresh)
		stop()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		requireSplitMarker(t, marker, time.Time{})
	})
}

func TestSplitReadinessClearsAfterEitherOwnerFails(t *testing.T) {
	for _, failHuman := range []bool{true, false} {
		name := "workload"
		if failHuman {
			name = "human"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				const interval = 30 * time.Second
				marker := filepath.Join(t.TempDir(), "reconcile.ready")
				humans, workloads := make(chan error), make(chan error)
				failed := workloads
				if failHuman {
					failed = humans
				}
				reports, done := make(chan error, 1), make(chan error, 1)
				start := time.Now()
				go func() {
					done <- reconcileSplit(ctx, interval, waitForPassResult(workloads), waitForPassResult(humans),
						func(err error) { reports <- err }, marker, nil)
				}()
				fail := errors.New("upstream unavailable")
				humans <- nil
				workloads <- nil
				synctest.Wait()
				requireSplitMarker(t, marker, start)
				time.Sleep(interval)
				failed <- fail
				if err := <-reports; !errors.Is(err, fail) {
					t.Fatalf("lost the owner failure: %v", err)
				}
				requireSplitMarker(t, marker, time.Time{})
				time.Sleep(interval)
				failed <- nil
				synctest.Wait()
				requireSplitMarker(t, marker, start)
				stop()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				requireSplitMarker(t, marker, time.Time{})
			})
		})
	}
}

func waitForPassResult(results <-chan error) func(context.Context) error {
	return func(ctx context.Context) error {
		select {
		case err := <-results:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func requireSplitMarker(t *testing.T, marker string, timestamp time.Time) {
	t.Helper()
	info, err := os.Lstat(marker)
	if timestamp.IsZero() {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("readiness marker should be absent, stat error = %v", err)
		}
		requireProbe(t, marker, 1)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(timestamp) {
		t.Fatalf("marker time = %v, want %v", info.ModTime(), timestamp)
	}
	requireProbe(t, marker, 0)
}
