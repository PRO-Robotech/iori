// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

type assignmentDatabaseRuntimeReport struct {
	readback      DatabaseEnrollmentReportReadback
	receiptDigest [sha256.Size]byte
}

// Select the OpenBao generation from the exact enrolled SQL pair. The
// observer also reads the currently scheduled assignment before and after
// reading OpenBao. Compare that observation to this writer's own binding.
func (d *databaseEnrollmentDirectory) readForWriter(ctx context.Context, confirmed dborderbridge.ConfirmedScopeEnrollment,
) (assignmentDatabaseRuntimeReport, error) {
	var empty assignmentDatabaseRuntimeReport
	if d == nil || d.reports == nil || d.confirm == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	generation, err := d.confirm(ctx, confirmed)
	if err != nil {
		return empty, err
	}
	if !jwsv1.ValidJTI(generation) || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	binding := confirmed.Binding
	readback, err := d.reports.Read(ctx, binding.Scope, generation)
	if err != nil {
		return empty, err
	}
	assignment := kindidentity.DatabaseEnrollmentConfirmation{
		Scope: binding.Scope, EnrollmentGeneration: generation, AssignmentID: d.targetID,
		AssignmentGeneration: binding.Generation, AssignmentRevision: binding.Revision,
		WorkloadServiceAccountID: binding.ServiceAccountID, WorkloadClientID: binding.ClientID,
		WALGeneration: confirmed.Approval.Generation,
	}
	if databaseEnrollmentReportAuthorization(readback.Assignment) != assignment {
		return empty, dborderowner.ErrDenied
	}
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(readback.Receipt)
	if err != nil {
		return empty, dborderowner.ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(readback.Assignment.ValidUntil) {
		return empty, dborderowner.ErrUnavailable
	}
	return assignmentDatabaseRuntimeReport{readback: readback, receiptDigest: digest}, nil
}

func (r assignmentDatabaseRuntimeReport) confirm(ctx context.Context, directory *databaseEnrollmentDirectory,
	confirmed dborderbridge.ConfirmedScopeEnrollment,
) error {
	current, err := directory.readForWriter(ctx, confirmed)
	if err != nil {
		return err
	}
	if current.receiptDigest != r.receiptDigest || current.readback.OpenBaoServerSPKISHA256 != r.readback.OpenBaoServerSPKISHA256 {
		return dborderowner.ErrDenied
	}
	return ctx.Err()
}

// The report provides public incarnation pins. The factory still supplies
// the separately enrolled writer, audit and credential authorities.
func (r assignmentDatabaseRuntimeReport) bind(runtime *NativeDatabaseOrderRuntime) error {
	receipt := r.readback.Receipt
	bao := &runtime.Owner.OpenBao
	if !pinAssignmentDatabaseValue(receipt.NamespaceID, &bao.Broker.AuditClock.Source.NamespaceID) ||
		!pinAssignmentDatabaseValue(receipt.BindingAccessor, &bao.Broker.AuditClock.Source.MountAccessor) ||
		!pinAssignmentDatabaseValue(receipt.Generation, &bao.Enrollment.Generation) ||
		!pinAssignmentDatabaseValue(r.readback.OpenBaoServerSPKISHA256, &bao.Broker.ServerSPKISHA256) {
		return dborderowner.ErrDenied
	}
	if probe := runtime.ProviderProbe; probe != nil && probe.OpenBao.DatabaseEnrollment != nil {
		// The first entry is the provisioner, in the verified receipt's
		// canonical role order.
		provisioner := receipt.Identities[0]
		pin, err := ownerFingerprint(provisioner.SPKISHA256)
		native := *probe.OpenBao.DatabaseEnrollment
		if err != nil || !pinAssignmentDatabaseValue(pin, &native.CertificateSPKISHA256) ||
			!pinAssignmentDatabaseValue(receipt.AuthMountAccessor, &native.AuthMountAccessor) ||
			!pinAssignmentDatabaseValue(provisioner.EntityID, &native.EntityID) {
			return dborderowner.ErrDenied
		}
		boundProbe := *probe
		boundProbe.OpenBao.DatabaseEnrollment = &native
		runtime.ProviderProbe = &boundProbe
	}
	return nil
}
