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
	_, err := o.migrationHandoffApproval(ctx, handoff)
	return err
}

func (o *JobApprovalObserver) migrationHandoffApproval(ctx context.Context, handoff JobMigrationHandoff) (*DeliveryApproval, error) {
	if o == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if !time.Now().Before(handoff.ValidUntil) {
		return nil, ErrApprovalDenied
	}
	witness := handoff.Witness
	approval, err := o.ObserveDelivery(ctx, witness.Pod)
	if err != nil {
		return nil, err
	}
	if approval == nil || !witness.valid(approval.Approval) || approval.jobMigration != witness {
		return nil, ErrApprovalDenied
	}
	attempt, err := jobissuance.NewAttempt(handoff.AttemptID, o.cfg.Scope.TargetID, approval.Approval, approval.Bindings)
	if err != nil || !handoff.Prepare.Matches(attempt) {
		return nil, ErrApprovalDenied
	}
	return approval, nil
}

// ReadSignedMigrationApproval reads the permit by decision ID from the exact
// WAL-confirmed private Job plan of an already prepared Pod. The selected
// decision comes from the sealed plan. It cannot select an unrelated receipt.
func (o *JobApprovalObserver) ReadSignedMigrationApproval(ctx context.Context, handoff JobMigrationHandoff, decisionID string) ([]byte, error) {
	return o.readSignedMigrationApproval(ctx, handoff, decisionID, nil)
}

// ReadConfirmedMigrationApproval independently reads the original WAL-confirmed
// Prepare receipt before a background controller acts on a saved handoff.
func (o *JobApprovalObserver) ReadConfirmedMigrationApproval(ctx context.Context, handoff JobMigrationHandoff, decisionID string,
	read func(context.Context, jobissuance.ReceiptLookup) (jobissuance.Receipt, error),
) ([]byte, error) {
	if read == nil {
		return nil, ErrApprovalUnavailable
	}
	return o.readSignedMigrationApproval(ctx, handoff, decisionID, read)
}

func (o *JobApprovalObserver) readSignedMigrationApproval(ctx context.Context, handoff JobMigrationHandoff, decisionID string,
	read func(context.Context, jobissuance.ReceiptLookup) (jobissuance.Receipt, error),
) ([]byte, error) {
	witness := handoff.Witness
	if !witness.Selection.Valid() || decisionID != witness.Selection.DecisionID {
		return nil, ErrApprovalDenied
	}
	approved, err := o.migrationHandoffApproval(ctx, handoff)
	if err != nil {
		return nil, err
	}
	if read != nil {
		a := approved.Approval
		receipt, err := read(ctx, jobissuance.ReceiptLookup{
			Scope: a.Scope, Job: a.Job, Pod: a.Query, AuditID: a.AuditID, ProtectedTargetsDigest: a.ProtectedTargetsDigest,
			ACLDigest: a.ACLDigest, Bindings: approved.Bindings, Marker: workloaddelivery.PrepareMarker{
				Version: workloaddelivery.PrepareWireVersion, AttemptID: handoff.AttemptID, Pod: a.Query, ReceiptDigest: handoff.Prepare.Digest,
			},
		})
		if err != nil || ctx.Err() != nil {
			return nil, ErrApprovalUnavailable
		}
		if receipt.Digest != handoff.Prepare.Digest || !receipt.RecordedAt.Equal(handoff.Prepare.RecordedAt) {
			return nil, ErrApprovalDenied
		}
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
