// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
)

const snapshotPublicationRetryDelay = 250 * time.Millisecond

// SnapshotReceipt identifies a confirmed snapshot and the exact observation
// point that can be supplied to workload readback.
type SnapshotReceipt struct {
	SnapshotID           string    `json:"snapshotId"`
	ObservedAt           time.Time `json:"observedAt"`
	InstallationID       string    `json:"installationId"`
	TargetID             string    `json:"targetId"`
	ComponentID          string    `json:"componentId"`
	AssignmentGeneration int64     `json:"assignmentGeneration"`
	SpecRevision         int64     `json:"specRevision"`
	InstanceIDs          []string  `json:"instanceIds"`
}

type snapshotPublisher interface {
	PublishWorkloadSnapshot(context.Context, effectreadback.WorkloadSnapshot) error
}

// SampleAndPublish takes one native point observation and returns its receipt
// after the protected publisher acknowledges it. Both the initial read and
// subsequent sampling window are bounded.
func (s *SnapshotSampler) SampleAndPublish(ctx context.Context, publisher *effectreadback.WorkloadPublishClient) (SnapshotReceipt, error) {
	window, err := s.Begin(ctx)
	if err != nil {
		return SnapshotReceipt{}, fmt.Errorf("begin native workload snapshot: %w", err)
	}

	ctx, cancel := context.WithDeadline(ctx, window.ExpiresAt())
	defer cancel()
	at := window.NotBefore()
	if err := waitForSnapshot(ctx, time.Until(at)); err != nil {
		return SnapshotReceipt{}, fmt.Errorf("wait for native workload observation point: %w", err)
	}
	return s.FinishAndPublish(ctx, window, at, publisher)
}

// FinishAndPublish verifies the chosen observation point and waits for
// acknowledgement of its immutable snapshot within the original window.
func (s *SnapshotSampler) FinishAndPublish(ctx context.Context, window SnapshotWindow, at time.Time,
	publisher *effectreadback.WorkloadPublishClient,
) (SnapshotReceipt, error) {
	return s.finishAndRecord(ctx, window, at, func(ctx context.Context, snapshot effectreadback.WorkloadSnapshot) error {
		return publishSnapshot(ctx, publisher, snapshot)
	})
}

// FinishAndStore verifies the complete point and records it in the colocated
// immutable store before releasing a receipt to the controller.
func (s *SnapshotSampler) FinishAndStore(ctx context.Context, window SnapshotWindow, at time.Time,
	writer effectreadback.WorkloadSnapshotWriter,
) (SnapshotReceipt, error) {
	if writer == nil {
		return SnapshotReceipt{}, ErrLaunchUnavailable
	}
	return s.finishAndRecord(ctx, window, at, writer.PutWorkloadSnapshot)
}

func (s *SnapshotSampler) finishAndRecord(ctx context.Context, window SnapshotWindow, at time.Time,
	record func(context.Context, effectreadback.WorkloadSnapshot) error,
) (SnapshotReceipt, error) {
	ctx, cancel := context.WithDeadline(ctx, window.ExpiresAt())
	defer cancel()
	snapshot, err := s.Finish(ctx, window, at)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			err = contextErr
		}
		return SnapshotReceipt{}, fmt.Errorf("finish native workload snapshot: %w", err)
	}
	MarkOrdinaryProofStep(ctx, "snapshot_record")
	if err := record(ctx, snapshot); err != nil {
		return SnapshotReceipt{}, fmt.Errorf("publish native workload snapshot %s: %w", snapshot.SnapshotID, err)
	}
	if err := ctx.Err(); err != nil {
		return SnapshotReceipt{}, err
	}
	return SnapshotReceipt{
		SnapshotID: snapshot.SnapshotID, ObservedAt: snapshot.ValidFrom, InstallationID: snapshot.InstallationID,
		TargetID: snapshot.TargetID, ComponentID: snapshot.ComponentID, InstanceIDs: snapshot.InstanceIDs,
		AssignmentGeneration: snapshot.Scope.AssignmentGeneration, SpecRevision: snapshot.Scope.SpecRevision,
	}, nil
}

func publishSnapshot(ctx context.Context, publisher snapshotPublisher, snapshot effectreadback.WorkloadSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for {
		err := publisher.PublishWorkloadSnapshot(ctx, snapshot)
		if !errors.Is(err, effectreadback.ErrWorkloadSnapshotUnconfirmed) {
			return err
		}
		// An unacknowledged request may have committed. Keep the complete
		// payload and ID so that the store can identify an exact replay.
		if stop := waitForSnapshot(ctx, snapshotPublicationRetryDelay); stop != nil {
			return fmt.Errorf("%w: %w", err, stop)
		}
	}
}

func waitForSnapshot(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return ctx.Err()
}
