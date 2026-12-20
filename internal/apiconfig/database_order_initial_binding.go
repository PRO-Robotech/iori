// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// The issuer runs in the controller. It reads exactly the same fresh report
// and fenced writer as the platform peer, without routing back over HTTP.
// An earlier report selects the enrollment but cannot authorize an effect.
func (s *activeDatabaseWriterSessions) initialBindingSource(pin DatabaseEnrollmentReportReadback) (kindidentity.DatabaseInitialBindingConfirmationSource, error) {
	receipt := pin.Receipt
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil || receipt.Version != kindidentity.DatabaseEnrollmentKubernetesVersion || s == nil ||
		s.installationID != receipt.Scope.InstallationID || s.enrollments == nil || s.enrollments.reports == nil {
		return nil, dborderowner.ErrInvalid
	}
	assignment := databaseEnrollmentReportAuthorization(pin.Assignment)
	return func(ctx context.Context, key dborderowner.Key) (kindidentity.DatabaseInitialBindingConfirmation, error) {
		var none kindidentity.DatabaseInitialBindingConfirmation
		started := time.Now()
		req := kindidentity.BaoDatabaseInitialBindingRequest{Version: 1, Key: key, Nonce: uuid.NewString(),
			Generation: receipt.Generation, ReceiptSHA256: digest}
		if !req.Valid() || key.Scope != receipt.Scope {
			return none, dborderowner.ErrDenied
		}
		entry, err := s.lookup(ctx, key.Scope)
		if err != nil || entry.readInitial == nil {
			return none, dborderowner.ErrUnavailable
		}
		return readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (kindidentity.DatabaseInitialBindingConfirmation, error) {
			result, err := s.readInitialBinding(read, entry, req, started)
			if err != nil {
				return none, err
			}
			if result.ServerSPKISHA256 != pin.OpenBaoServerSPKISHA256 || databaseEnrollmentReportAuthorization(result.Confirmation.Assignment) != assignment {
				return none, dborderowner.ErrDenied
			}
			return result.Confirmation, nil
		})
	}, nil
}

// Call only within readActiveDatabaseWriter. Both transports must stop on
// withdrawal of that exact writer and obey the earlier of the two deadlines.
func (s *activeDatabaseWriterSessions) readInitialBinding(read context.Context, entry *activeDatabaseWriterSession,
	req kindidentity.BaoDatabaseInitialBindingRequest, started time.Time,
) (kindidentity.BaoDatabaseInitialBindingResponse, error) {
	var none kindidentity.BaoDatabaseInitialBindingResponse
	report, err := s.enrollments.reports.Read(read, req.Key.Scope, req.Generation)
	if err != nil || report.Receipt.Version != kindidentity.DatabaseEnrollmentKubernetesVersion {
		return none, dborderowner.ErrUnavailable
	}
	confirmed, cancel := context.WithDeadline(read, report.Assignment.ValidUntil)
	defer cancel()
	if confirmed.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	fact, err := entry.readInitial(confirmed, req.Key)
	if err != nil {
		return none, err
	}
	deadline, _ := confirmed.Deadline()
	if deadline.Before(fact.ValidUntil) {
		fact.ValidUntil = deadline.UTC()
	}
	return joinInitialDatabaseBinding(req, entry.publicationID, report, fact, started)
}

func joinInitialDatabaseBinding(req kindidentity.BaoDatabaseInitialBindingRequest, writer string, report DatabaseEnrollmentReportReadback,
	fact dborderbridge.NativeInitialBindingObservation, started time.Time,
) (kindidentity.BaoDatabaseInitialBindingResponse, error) {
	var none kindidentity.BaoDatabaseInitialBindingResponse
	r := report.Receipt
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(r)
	pin := databaseidentity.OpenBaoEnrollment{Generation: r.Generation, NamespaceID: r.NamespaceID, MountAccessor: r.BindingAccessor}
	if err != nil || digest != req.ReceiptSHA256 || r.Version != kindidentity.DatabaseEnrollmentKubernetesVersion ||
		r.Scope != req.Key.Scope || r.Generation != req.Generation || fact.Enrollment != pin ||
		fact.ServerSPKISHA256 != report.OpenBaoServerSPKISHA256 || fact.Vault.Namespace != r.Namespace ||
		fact.Vault.KVMount != r.BindingMount || fact.Vault.Origin != databaseOpenBaoOrigin {
		return none, dborderowner.ErrDenied
	}
	now := time.Now()
	a := kindidentity.DatabaseEnrollmentConfirmation{Scope: r.Scope, EnrollmentGeneration: r.Generation,
		AssignmentID: fact.AssignmentID, AssignmentGeneration: fact.AssignmentGeneration, AssignmentRevision: fact.AssignmentRevision,
		WorkloadServiceAccountID: fact.WorkloadServiceAccountID, WorkloadClientID: fact.WorkloadClientID,
		WALGeneration: fact.WALGeneration, ObservedAt: fact.ObservedAt.UTC(), ValidUntil: fact.ValidUntil.UTC()}
	if !report.Assignment.ValidEnrollment(r.Scope, r.Generation, started, now) || a.ValidUntil.After(report.Assignment.ValidUntil) ||
		databaseEnrollmentReportAuthorization(a) != databaseEnrollmentReportAuthorization(report.Assignment) {
		return none, dborderowner.ErrDenied
	}
	fact.Accepted.AcceptedAt = fact.Accepted.AcceptedAt.UTC()
	reply := kindidentity.BaoDatabaseInitialBindingResponse{
		Request: req, ServerSPKISHA256: fact.ServerSPKISHA256,
		Confirmation: kindidentity.DatabaseInitialBindingConfirmation{WriterSessionID: writer, Assignment: a,
			Enrollment: kindidentity.DatabaseInitialBindingEnrollment{
				Order: fact.Accepted, Binding: fact.Binding, Vault: fact.Vault, OpenBao: fact.Enrollment,
			}},
	}
	if !reply.Valid(req, started, now) {
		return none, dborderowner.ErrDenied
	}
	return reply, nil
}
