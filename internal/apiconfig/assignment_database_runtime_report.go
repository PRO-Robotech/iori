// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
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
	if runtime == nil || !r.readback.validIssuer() {
		return dborderowner.ErrDenied
	}
	if digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(receipt); err != nil || digest != r.receiptDigest {
		return dborderowner.ErrDenied
	}
	bao := &runtime.Owner.OpenBao
	if !pinAssignmentDatabaseValue(receipt.NamespaceID, &bao.Broker.AuditClock.Source.NamespaceID) ||
		!pinAssignmentDatabaseValue(receipt.BindingAccessor, &bao.Broker.AuditClock.Source.MountAccessor) ||
		!pinAssignmentDatabaseValue(receipt.Generation, &bao.Enrollment.Generation) ||
		!pinAssignmentDatabaseValue(r.readback.OpenBaoServerSPKISHA256, &bao.Broker.ServerSPKISHA256) {
		return dborderowner.ErrDenied
	}
	if probe := runtime.ProviderProbe; probe != nil && probe.OpenBao.DatabaseEnrollment != nil {
		if receipt.Version != 1 || len(receipt.Identities) == 0 {
			return dborderowner.ErrDenied
		}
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

// Kubernetes enrollment confirms the namespace and mounts. The factory must
// still prove that it can enroll a particular order. Check both authorities
// against the final bound broker and never extend either observation's TTL.
func (r assignmentDatabaseRuntimeReport) bindProbe(directory *databaseEnrollmentDirectory,
	confirmed dborderbridge.ConfirmedScopeEnrollment, runtime *NativeDatabaseOrderRuntime,
) error {
	receipt := r.readback.Receipt
	if receipt.Version != kindidentity.DatabaseEnrollmentKubernetesVersion {
		return nil
	}
	if directory == nil || runtime == nil || runtime.ProviderProbe == nil ||
		runtime.ProviderProbe.OpenBao.DatabaseEnrollment != nil || runtime.ProviderProbe.OpenBao.ConfirmEnrollment == nil {
		return dborderowner.ErrDenied
	}
	broker := &runtime.Owner.OpenBao.Broker
	expected := dbordereffect.OpenBaoProviderEnrollmentQuery{
		Scope: broker.Scope, Class: spec.DatabaseClassPostgresSmall, Audit: broker.AuditClock.Source,
		VaultPathPrefix: broker.VaultPathPrefix, Generation: runtime.Owner.OpenBao.Enrollment.Generation, ServerSPKI: broker.ServerSPKISHA256,
	}
	if expected.Scope != confirmed.Binding.Scope || expected.Scope != receipt.Scope ||
		expected.Generation != receipt.Generation || expected.ServerSPKI != r.readback.OpenBaoServerSPKISHA256 ||
		expected.Audit.Vault != broker.Vault || expected.Audit.Vault.Namespace != receipt.Namespace ||
		expected.Audit.Vault.KVMount != receipt.BindingMount || expected.Audit.NamespaceID != receipt.NamespaceID ||
		expected.Audit.MountAccessor != receipt.BindingAccessor || expected.VaultPathPrefix != receipt.BindingMount+"/data/orders" {
		return dborderowner.ErrDenied
	}
	probe := *runtime.ProviderProbe
	authorize := probe.OpenBao.ConfirmEnrollment
	probe.OpenBao.ConfirmEnrollment = func(ctx context.Context, query dbordereffect.OpenBaoProviderEnrollmentQuery) (dbordereffect.OpenBaoProviderEnrollmentObservation, error) {
		var none dbordereffect.OpenBaoProviderEnrollmentObservation
		if query != expected {
			return none, dborderowner.ErrDenied
		}
		current, err := directory.readForWriter(ctx, confirmed)
		if err != nil {
			return none, err
		}
		if current.receiptDigest != r.receiptDigest || current.readback.OpenBaoServerSPKISHA256 != expected.ServerSPKI {
			return none, dborderowner.ErrDenied
		}
		expires := current.readback.Assignment.ValidUntil
		ctx, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		started := time.Now()
		evidence, err := authorize(ctx, query)
		if err != nil {
			return none, err
		}
		now := time.Now()
		if ctx.Err() != nil || evidence.Query != expected || evidence.MeasuredAt.Before(started) ||
			evidence.MeasuredAt.After(now) || !now.Before(evidence.ValidUntil) || !now.Before(expires) {
			return none, dborderowner.ErrUnavailable
		}
		if expires.Before(evidence.ValidUntil) {
			evidence.ValidUntil = expires
		}
		return evidence, nil
	}
	runtime.ProviderProbe = &probe
	return nil
}
