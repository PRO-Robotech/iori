// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type AssignmentCNPGJobMigrationDeliveryConfig struct {
	ApprovalKey    ed25519.PublicKey
	ReadState      dbordereffect.ReadCNPGMigrationState
	ReadMachineTLS dbordereffect.ReadCNPGMigrationMachineTLS
	Journal        dbordereffect.CNPGMigrationLeaseJournal
	Stage          *dbordereffect.CNPGMigrationOpenBaoStage
}

// AssignmentCNPGJobMigrationDelivery binds existing scoped authorities to the
// native Job Prepare handler. It has no general secret-read route.
type AssignmentCNPGJobMigrationDelivery struct {
	verifier *dbordereffect.CNPGMigrationVerifier
	config   AssignmentCNPGJobMigrationDeliveryConfig
}

func NewAssignmentCNPGJobMigrationDelivery(cfg AssignmentCNPGJobMigrationDeliveryConfig) (*AssignmentCNPGJobMigrationDelivery, error) {
	if cfg.ReadMachineTLS == nil || cfg.Journal == nil || cfg.Stage == nil {
		return nil, dborderowner.ErrInvalid
	}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(cfg.ApprovalKey, cfg.ReadState)
	if err != nil {
		return nil, err
	}
	cfg.ApprovalKey, cfg.ReadState = nil, nil
	return &AssignmentCNPGJobMigrationDelivery{verifier: verifier, config: cfg}, nil
}

// ForObserver is assigned to ResolvedJobDelivery.Migration for each reviewed
// Job scope. The approval and current Pod are independently re-read.
func (d *AssignmentCNPGJobMigrationDelivery) ForObserver(observer *workloadfederation.JobApprovalObserver) workloadfederation.DeliverJobMigration {
	if d == nil || d.verifier == nil || observer == nil {
		return nil
	}
	return func(ctx context.Context, handoff workloadfederation.JobMigrationHandoff) (workloadfederation.JobMigrationMaterial, error) {
		return d.deliver(ctx, observer, handoff)
	}
}

func (d *AssignmentCNPGJobMigrationDelivery) deliver(ctx context.Context, observer *workloadfederation.JobApprovalObserver,
	handoff workloadfederation.JobMigrationHandoff,
) (workloadfederation.JobMigrationMaterial, error) {
	var empty workloadfederation.JobMigrationMaterial
	witness := handoff.Witness
	selection := witness.Selection
	raw, err := observer.ReadSignedMigrationApproval(ctx, handoff, selection.DecisionID)
	if err != nil {
		return empty, err
	}
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(selection, raw)
	if err != nil {
		return empty, workloadfederation.ErrApprovalDenied
	}
	job := receipt.Approval.Target.Job
	if job.Key != witness.Run.Key || job.Gate != witness.Run.Gate ||
		job.DefinitionDigest != witness.Run.DefinitionDigest || job.ImageDigest != witness.ImageDigest {
		return empty, workloadfederation.ErrApprovalDenied
	}
	ctx, cancel := context.WithDeadline(ctx, handoff.ValidUntil)
	defer cancel()
	pod := dbordereffect.CNPGMigrationPod{Name: witness.Pod.PodName, UID: witness.Pod.PodUID}
	readJob := func(ctx context.Context, key jobledger.Key, requested dbordereffect.CNPGMigrationPod) (dbordereffect.CNPGMigrationJobWitness, error) {
		var empty dbordereffect.CNPGMigrationJobWitness
		if key != job.Key || pod != requested {
			return empty, dborderowner.ErrDenied
		}
		if err := observer.ConfirmMigrationHandoff(ctx, handoff); err != nil {
			if errors.Is(err, workloadfederation.ErrApprovalDenied) {
				return empty, dborderowner.ErrDenied
			}
			return empty, dborderowner.ErrUnavailable
		}
		return dbordereffect.CNPGMigrationJobWitness{Run: witness.Run, Pod: pod, ServiceAccountUID: witness.ServiceAccountUID,
			PodAuditID: witness.AuditID, ImageDigest: witness.ImageDigest, AdmittedTemplateDigest: witness.TemplateDigest,
			ValidUntil: handoff.ValidUntil}, nil
	}
	broker, err := dbordereffect.NewCNPGMigrationBroker(d.verifier, readJob, d.config.ReadMachineTLS)
	if err != nil {
		return empty, workloadfederation.ErrApprovalUnavailable
	}
	coordinator, err := dbordereffect.NewCNPGMigrationCoordinator(broker, d.config.Journal, d.config.Stage)
	if err != nil {
		return empty, workloadfederation.ErrApprovalUnavailable
	}
	material, err := coordinator.Issue(ctx, receipt.Approval, receipt.Signature, pod)
	if errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) {
		return empty, workloadfederation.ErrApprovalDenied
	}
	if err != nil || ctx.Err() != nil {
		return empty, workloadfederation.ErrApprovalUnavailable
	}
	// The control journal commits after tenant SQL and its readback. Recheck
	// the human grant and current database after that commit before release.
	_, err = d.verifier.Verify(ctx, receipt.Approval, receipt.Signature)
	if errors.Is(err, dborderowner.ErrDenied) {
		_ = coordinator.Revoke(ctx, dbordereffect.CNPGMigrationLeaseRequest{
			Key: material.Lease, Job: job.Key, ExpiresAt: receipt.Approval.ExpiresAt.UTC().Truncate(time.Microsecond),
		})
		return empty, workloadfederation.ErrApprovalDenied
	}
	if err != nil || ctx.Err() != nil {
		return empty, workloadfederation.ErrApprovalUnavailable
	}
	return workloadfederation.JobMigrationMaterial{DSN: material.DSN, CA: string(material.CA), ValidUntil: material.Identity.ValidUntil}, nil
}
