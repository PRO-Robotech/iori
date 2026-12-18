// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestJournalScopeLocksSerializeOnlyTheSameRecordAndReleaseCanceledWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locks journalScopeLocks
		first, err := locks.acquire(t.Context(), "environment-a")
		if err != nil {
			t.Fatal(err)
		}
		other, err := locks.acquire(t.Context(), "environment-b")
		if err != nil {
			t.Fatal(err)
		}
		other()

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			release, err := locks.acquire(ctx, "environment-a")
			if release != nil {
				release()
			}
			result <- err
		}()
		if err := <-result; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a canceled same-record writer received the lock: %v", err)
		}
		first()
		next, err := locks.acquire(t.Context(), "environment-a")
		if err != nil {
			t.Fatal(err)
		}
		next()
		if len(locks.gates) != 0 {
			t.Fatal("journal locks retained an idle Environment key")
		}
	})
}
