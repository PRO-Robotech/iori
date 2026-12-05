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
	first, cancelFirst := context.WithTimeout(ctx, snapshotWindowLifetime)
	window, err := s.Begin(first)
	if contextErr := first.Err(); contextErr != nil {
		err = contextErr
	}
	cancelFirst()
	if err != nil {
		return SnapshotReceipt{}, fmt.Errorf("begin native workload snapshot: %w", err)
	}

	ctx, cancel := context.WithDeadline(ctx, window.ExpiresAt())
	defer cancel()
	at := window.NotBefore()
	if err := waitForSnapshot(ctx, time.Until(at)); err != nil {
		return SnapshotReceipt{}, fmt.Errorf("wait for native workload observation point: %w", err)
	}
	snapshot, err := s.Finish(ctx, window, at)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			err = contextErr
		}
		return SnapshotReceipt{}, fmt.Errorf("finish native workload snapshot: %w", err)
	}
	if err := publishSnapshot(ctx, publisher, snapshot); err != nil {
		return SnapshotReceipt{}, fmt.Errorf("publish native workload snapshot %s: %w", snapshot.SnapshotID, err)
	}
	return SnapshotReceipt{
		SnapshotID: snapshot.SnapshotID, ObservedAt: at, InstallationID: snapshot.InstallationID,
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
