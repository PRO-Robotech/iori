// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"bytes"
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// JobMigrationApproval comes from the installed plan owner after its WAL
// barrier. Neither the Pod nor a user-supplied manifest selects a verifier.
type JobMigrationApproval struct {
	Selection workloaddelivery.JobMigrationSelection
	Receipt   []byte
	Verifier  *dbordereffect.CNPGMigrationVerifier
}

type jobMigration struct {
	selection workloaddelivery.JobMigrationSelection
	receipt   []byte
	signed    dbordereffect.CNPGMigrationApprovalReceipt
	verifier  *dbordereffect.CNPGMigrationVerifier
}

// Keep the factory used by other runs free of per-run authorization.
func (f *MaterialFactory) withJobMigration(in JobMigrationApproval) (*MaterialFactory, error) {
	if f == nil || f.jobRenderer == nil || f.migration != nil || in.Verifier == nil {
		return nil, jobledger.ErrInvalid
	}
	receipt := bytes.Clone(in.Receipt)
	signed, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(in.Selection, receipt)
	if err != nil || signed.Approval.Target.Job.Key.Address.EnvironmentID ==
		signed.Approval.Target.Database.Order.Key.Scope.Address.EnvironmentID {
		return nil, jobledger.ErrDenied
	}
	bound := *f
	bound.migration = &jobMigration{selection: in.Selection, receipt: receipt, signed: signed, verifier: in.Verifier}
	return &bound, nil
}

func (f *MaterialFactory) migrationSelection() workloaddelivery.JobMigrationSelection {
	if f.migration == nil {
		return workloaddelivery.JobMigrationSelection{}
	}
	return f.migration.selection
}

func (f *MaterialFactory) matchesJobMigration(q controllertarget.JobPlanQuery) bool {
	components := q.Current.GetSpec().GetComponents()
	if f.migration == nil {
		return len(components) == 1 && components[0].GetDatabaseMigration() == nil
	}
	target := f.migration.signed.Approval.Target
	job := target.Job
	if job.Key != q.Key || job.Gate != q.Gate || job.DefinitionDigest != q.DefinitionDigest ||
		job.SpecDigest != q.Current.GetSpecDigest() || len(components) != 1 ||
		components[0].GetComponentId() != job.Key.ComponentID || components[0].GetRunKey() != job.Key.RunKey ||
		components[0].GetKind() != "job" {
		return false
	}
	request := components[0].GetDatabaseMigration()
	if request == nil || request.GetEnvironmentId() != target.Database.Order.Key.Scope.Address.EnvironmentID ||
		request.GetRequestId() != target.Database.Order.Key.RequestID ||
		request.GetRegisteredVersion() != target.Database.RegisteredVersion {
		return false
	}
	image, err := spec.ParseImage(components[0].GetImage())
	return err == nil && image.Digest == job.ImageDigest
}

// Re-read the human grant, registered database, current primary and Job
// at each existing admission boundary, including the final publication.
func (f *MaterialFactory) confirmJobMigration(ctx context.Context, q controllertarget.JobPlanQuery) error {
	if !f.matchesJobMigration(q) {
		return jobledger.ErrStale
	}
	if f.migration == nil {
		return nil
	}
	signed := f.migration.signed
	if _, err := f.migration.verifier.Verify(ctx, signed.Approval, signed.Signature); err != nil {
		if errors.Is(err, dborderowner.ErrUnavailable) {
			return jobledger.ErrUnavailable
		}
		return jobledger.ErrDenied
	}
	return ctx.Err()
}
