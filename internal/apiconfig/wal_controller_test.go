// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWALControllerReconcilesBeforeServingAndMonitorsDrift(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var observations, starts atomic.Int32
		drift := errors.New("replaced immutable intake")
		observe := func(ctx context.Context) error {
			switch observations.Add(1) {
			case 1, 2:
				if starts.Load() != 0 {
					t.Error("service started before WAL confirmation")
				}
				return errors.New("database still starting")
			case 3, 4:
				return nil
			default:
				return drift
			}
		}
		serve := func(ctx context.Context) error {
			starts.Add(1)
			if observations.Load() != 3 || time.Since(start) != 3*time.Second {
				t.Error("startup did not wait for confirmation and backoff")
			}
			<-ctx.Done()
			return ctx.Err()
		}
		err := runWALController(t.Context(), observe, serve)
		if !errors.Is(err, drift) || observations.Load() != 5 || starts.Load() != 1 ||
			time.Since(start) != 3*time.Second+2*walControllerInterval {
			t.Fatalf("observations=%d starts=%d duration=%v error=%v", observations.Load(), starts.Load(), time.Since(start), err)
		}
	})
}

func TestWALControllerStopsOnShutdownOrDependentExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		count := 0
		err := runWALController(ctx, func(context.Context) error {
			count++
			return errors.New("no admission")
		}, func(context.Context) error {
			t.Fatal("dependent service started with no admission")
			return nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || count < 2 || count > 5 {
			t.Fatalf("attempts=%d error=%v", count, err)
		}
		start := time.Now()
		for _, result := range []error{nil, errors.New("listener failure")} {
			err = runWALController(t.Context(), func(context.Context) error { return nil },
				func(context.Context) error { return result })
			if !errors.Is(err, result) || !time.Now().Equal(start) {
				t.Fatalf("controller outlived its dependent service: %v", err)
			}
		}
	})
}
