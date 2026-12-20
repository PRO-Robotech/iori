// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// JobMigrationWitness combines the exact migration selected in the sealed
// delivery profile and the independently read native Job and Pod creation.
type JobMigrationWitness struct {
	Selection                   workloaddelivery.JobMigrationSelection
	Run                         jobledger.ActiveRunQuery
	Pod                         ApprovalQuery
	ServiceAccountUID, AuditID  string
	ImageDigest, TemplateDigest string
	SpecDigest                  string
}

func (w JobMigrationWitness) valid(approval Approval) bool {
	return w.Selection.Valid() && approval.MatchesJob(w.Run.Gate.Scope.TargetID) && w.Run.Gate.Open &&
		w.Run.Key.RunKey == approval.Job.RunKey && w.Run.JobUID == approval.Job.UID &&
		w.Run.DefinitionDigest == approval.Job.DefinitionDigest && w.Run.ChangeDigest == approval.Job.ChangeDigest &&
		w.Pod == approval.Query && w.ServiceAccountUID == approval.Scope.ServiceAccountUID && w.AuditID == approval.AuditID &&
		workloaddelivery.ValidMaterialDigest(w.ImageDigest) && workloaddelivery.ValidMaterialDigest(w.TemplateDigest) &&
		workloaddelivery.ValidMaterialDigest(w.SpecDigest)
}

// JobMigrationHandoff authorizes a provider to attempt a separate SQL lease.
// Its returned material is held until the same live Job and Pod are verified
// again. The provider checks the human approval and owns credential retirement.
type JobMigrationHandoff struct {
	Witness    JobMigrationWitness
	AttemptID  string
	Prepare    jobissuance.Receipt
	ValidUntil time.Time
}

type JobMigrationMaterial struct {
	DSN        string `json:"-"`
	CA         string
	ValidUntil time.Time
}

func (JobMigrationMaterial) String() string   { return "[Job migration material redacted]" }
func (JobMigrationMaterial) GoString() string { return "[Job migration material redacted]" }

type DeliverJobMigration func(context.Context, JobMigrationHandoff) (JobMigrationMaterial, error)

// ReadMigrationWitness refreshes the Job, Pod admission, materials and ACL
// for a migration handler within the already reviewed Prepare request.
func (o *JobApprovalObserver) ReadMigrationWitness(ctx context.Context, query ApprovalQuery) (JobMigrationWitness, error) {
	approval, err := o.ObserveDelivery(ctx, query)
	if err != nil {
		return JobMigrationWitness{}, err
	}
	if approval == nil || !approval.jobMigration.valid(approval.Approval) {
		return JobMigrationWitness{}, ErrApprovalDenied
	}
	return approval.jobMigration, nil
}

func (o *DeliveryOwner) prepareMigration(ctx context.Context, attemptID string, current DeliveryApproval,
	receipt jobissuance.Receipt,
) ([]workloaddelivery.Value, error) {
	witness := current.jobMigration
	until, deadline := ctx.Deadline()
	if o.jobMigration == nil || !deadline || !time.Now().Before(until) || !witness.valid(current.Approval) ||
		!jwsv1.ValidJTI(attemptID) || !workloaddelivery.ValidMaterialDigest(receipt.Digest) || receipt.RecordedAt.IsZero() {
		return nil, ErrApprovalDenied
	}
	material, err := o.jobMigration(ctx, JobMigrationHandoff{
		Witness: witness, AttemptID: attemptID, Prepare: receipt, ValidUntil: until,
	})
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !time.Now().Before(material.ValidUntil) || !strings.HasPrefix(material.DSN, "postgresql://") ||
		len(material.DSN) > 8<<10 || !strings.HasPrefix(material.CA, "-----BEGIN CERTIFICATE-----\n") ||
		len(material.CA) > 64<<10 || strings.ContainsRune(material.DSN, 0) || strings.ContainsRune(material.CA, 0) {
		return nil, ErrApprovalUnavailable
	}
	if diagnostic, ok := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic); ok {
		diagnostic.releaseUntil = earlierTokenDeadline(until, material.ValidUntil)
	}
	return []workloaddelivery.Value{
		{FileName: workloaddelivery.MigrationDatabaseURLFile, Version: workloaddelivery.MigrationFileVersion, Value: material.DSN},
		{FileName: workloaddelivery.MigrationDatabaseCAFile, Version: workloaddelivery.MigrationFileVersion, Value: material.CA},
	}, nil
}
