// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ConfirmMigrationHandoff re-observes the exact admitted Pod, active Job and
// ACL, then reconstructs the immutable Prepare receipt selected by the owner.
func (o *JobApprovalObserver) ConfirmMigrationHandoff(ctx context.Context, handoff JobMigrationHandoff) error {
	if o == nil || ctx == nil || ctx.Err() != nil {
		return ErrApprovalUnavailable
	}
	if !time.Now().Before(handoff.ValidUntil) {
		return ErrApprovalDenied
	}
	witness := handoff.Witness
	approval, err := o.ObserveDelivery(ctx, witness.Pod)
	if err != nil {
		return err
	}
	if approval == nil || !witness.valid(approval.Approval) || approval.jobMigration != witness {
		return ErrApprovalDenied
	}
	attempt, err := jobissuance.NewAttempt(handoff.AttemptID, o.cfg.Scope.TargetID, approval.Approval, approval.Bindings)
	if err != nil || !handoff.Prepare.Matches(attempt) {
		return ErrApprovalDenied
	}
	return nil
}

// ReadSignedMigrationApproval reads the permit by decision ID from the exact
// WAL-confirmed private Job plan of an already prepared Pod. The selected
// decision comes from the sealed plan. It cannot select an unrelated receipt.
func (o *JobApprovalObserver) ReadSignedMigrationApproval(ctx context.Context, handoff JobMigrationHandoff, decisionID string) ([]byte, error) {
	witness := handoff.Witness
	if !witness.Selection.Valid() || decisionID != witness.Selection.DecisionID {
		return nil, ErrApprovalDenied
	}
	if err := o.ConfirmMigrationHandoff(ctx, handoff); err != nil {
		return nil, err
	}
	saved, err := o.cfg.Plans.ReadCurrentJobDelivery(ctx)
	if errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale) {
		return nil, ErrApprovalDenied
	}
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	run := witness.Run
	run.JobUID = "" // The persisted plan predates native Job creation.
	if saved == nil || saved.Run != run || saved.ImageDigest != witness.ImageDigest ||
		!o.matchesPlan(saved.Run, saved.Profile, witness.Pod) {
		return nil, ErrApprovalDenied
	}
	profile := saved.Profile
	if profile.DirectDelivery.JobMigration != witness.Selection || len(profile.JobMigrationApproval) == 0 ||
		len(profile.JobMigrationApproval) > workloaddelivery.MaxJobMigrationApprovalBytes {
		return nil, ErrApprovalDenied
	}
	return bytes.Clone(profile.JobMigrationApproval), nil
}
