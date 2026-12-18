// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// A successful GetTarget can observe first publication or barrier acceptance
// after LIST. This is a hint for read-only rediscovery, never a V20 conflict
// and never authority to provision, open a gate or report an observation.
type nativePendingProgress struct {
	confirmed snapshot
	receipt   *kubeobserve.WorkloadCreationReceipt
}

func (e *nativePendingProgress) Error() string {
	if e.confirmed.mode == activeMode {
		return "initial assignment barrier accepted during discovery"
	}
	return "first assignment revision published during discovery"
}

func (e *nativePendingProgress) Unwrap() error { return errTargetChanged }

func nativePendingSummaryAdvanced(before, after *ioriv1.ControllerTargetSummary) bool {
	if before.GetMode() != pendingMode || before.GetGeneration() != 1 || before.GetAddress() == nil ||
		len(before.ProtoReflect().GetUnknown()) != 0 || len(before.GetAddress().ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	next := proto.CloneOf(before)
	switch {
	case before.Revision == nil:
		next.Revision = proto.Int64(1)
	case before.GetRevision() > 0:
		next.Mode = activeMode
	default:
		return false
	}
	return proto.Equal(next, after)
}

// Read the full target again without binding an owner. When two full
// snapshots are available, only the fields of that single transition may
// change. A replay must see exactly the confirmed snapshot on both reads.
func (c *Controller) confirmNativePending(ctx context.Context, candidate targetCandidate, initial snapshot, allowAdvance bool) error {
	if initial.target.GetLiveWorkloadIdentity() != nil {
		return errTargetChanged
	}
	_, fresh, _, err := c.readInstallationCandidate(ctx, candidate.address(), candidate.summary, allowAdvance)
	if progress, ok := err.(*nativePendingProgress); ok {
		expected := proto.CloneOf(initial.target)
		if progress.confirmed.mode == activeMode {
			expected.Target.Mode = activeMode
			expected.LiveWorkloadIdentity = progress.confirmed.target.GetLiveWorkloadIdentity()
		} else {
			expected.Target.Revision = proto.Int64(1)
			expected.Current = progress.confirmed.target.GetCurrent()
		}
		if !proto.Equal(expected, progress.confirmed.target) {
			return errTargetChanged
		}
	}
	if err != nil {
		return err
	}
	if !proto.Equal(initial.target, fresh.target) {
		return errTargetChanged
	}
	return ctx.Err()
}
