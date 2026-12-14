// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
)

type publishSnapshotFunc func(context.Context, effectreadback.WorkloadSnapshot) error

func (f publishSnapshotFunc) PublishWorkloadSnapshot(ctx context.Context, snapshot effectreadback.WorkloadSnapshot) error {
	return f(ctx, snapshot)
}

func TestPublishSnapshotReplaysOnlyAnUnconfirmedObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		snapshot := effectreadback.WorkloadSnapshot{
			WorkloadSelection: effectreadback.WorkloadSelection{InstanceIDs: []string{"pod-a", "pod-b"}},
			SnapshotID:        "snapshot-id", MeasuredAt: now, ValidFrom: now.Add(-time.Millisecond),
			ValidThrough: now.Add(-time.Millisecond), Data: json.RawMessage(`{"instances":[]}`),
		}
		attempts := 0
		publisher := publishSnapshotFunc(func(_ context.Context, sent effectreadback.WorkloadSnapshot) error {
			attempts++
			if !reflect.DeepEqual(sent, snapshot) {
				t.Fatalf("attempt %d sent a different snapshot", attempts)
			}
			if attempts == 1 {
				return effectreadback.ErrWorkloadSnapshotUnconfirmed
			}
			return nil
		})
		if err := publishSnapshot(t.Context(), publisher, snapshot); err != nil || attempts != 2 {
			t.Fatalf("replay attempts = %d, err = %v", attempts, err)
		}

		attempts = 0
		publisher = publishSnapshotFunc(func(context.Context, effectreadback.WorkloadSnapshot) error {
			attempts++
			return effectreadback.ErrInvalidWorkloadSnapshot
		})
		if err := publishSnapshot(t.Context(), publisher, snapshot); !errors.Is(err, effectreadback.ErrInvalidWorkloadSnapshot) || attempts != 1 {
			t.Fatalf("invalid attempts = %d, err = %v", attempts, err)
		}
	})
}

func TestPublishSnapshotStopsAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*snapshotPublicationRetryDelay-time.Millisecond)
		defer cancel()
		attempts := 0
		publisher := publishSnapshotFunc(func(context.Context, effectreadback.WorkloadSnapshot) error {
			attempts++
			return effectreadback.ErrWorkloadSnapshotUnconfirmed
		})
		err := publishSnapshot(ctx, publisher, effectreadback.WorkloadSnapshot{})
		if !errors.Is(err, effectreadback.ErrWorkloadSnapshotUnconfirmed) || !errors.Is(err, context.DeadlineExceeded) || attempts != 2 {
			t.Fatalf("deadline attempts = %d, err = %v", attempts, err)
		}
	})
}
