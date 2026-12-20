// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestBindingLeaseWaitsForWALWithoutRestarting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		attempts := 0
		err := waitForBindingLeaseRegistry(t.Context(), func(ctx context.Context) error {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != 8*time.Second {
				t.Fatalf("single registry read lost its deadline")
			}
			attempts++
			if attempts < 3 {
				return dborderowner.ErrUnavailable
			}
			return nil
		})
		if err != nil || attempts != 3 || time.Since(started) != 4*time.Second {
			t.Fatalf("unexpected readiness result after %d attempts: %v", attempts, err)
		}
	})
	for _, permanent := range []error{dborderowner.ErrDenied, dborderowner.ErrInvalid, dborderowner.ErrConflict} {
		attempts := 0
		err := waitForBindingLeaseRegistry(t.Context(), func(context.Context) error {
			attempts++
			return permanent
		})
		if !errors.Is(err, permanent) || attempts != 1 {
			t.Fatalf("permanent error retried or lost: %v (%d attempts)", err, attempts)
		}
	}
}

func TestBindingLeaseRegistryStopsOnCancellationOrDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		err := waitForBindingLeaseRegistry(t.Context(), func(ctx context.Context) error {
			<-ctx.Done()
			return dborderowner.ErrUnavailable
		})
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != 4*time.Minute {
			t.Fatalf("startup did not expire on time: %v after %v", err, time.Since(started))
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	attempts := 0
	err := waitForBindingLeaseRegistry(ctx, func(context.Context) error {
		attempts++
		cancel()
		return dborderowner.ErrUnavailable
	})
	if !errors.Is(err, context.Canceled) || attempts != 1 {
		t.Fatalf("registry wait ignored shutdown: %v", err)
	}
}
