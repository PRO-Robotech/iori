//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// The platform controller can ask for one pre-CAS observation over the same
// authenticated, bounded directory connection used for publication. Only a
// fresh V2 report and a live scoped effect writer can answer the request.
func (d databasePublicationDirectory) serveInitialBinding(ctx context.Context, w http.ResponseWriter, r *http.Request, raw []byte, started time.Time) {
	var req kindidentity.BaoDatabaseInitialBindingRequest
	if !kindidentity.DecodeBaoDatabaseInitialBindingPacket(raw, &req) || !req.Valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !d.allowsScope(req.Key.Scope) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	s := d.writers
	entry, err := s.lookup(ctx, req.Key.Scope)
	if err != nil || entry.readInitial == nil || s.enrollments == nil || s.enrollments.reports == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	committed := false
	_, err = readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (struct{}, error) {
		report, err := s.enrollments.reports.Read(read, req.Key.Scope, req.Generation)
		if err != nil || report.Receipt.Version != kindidentity.DatabaseEnrollmentKubernetesVersion {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		confirmed, cancel := context.WithDeadline(read, report.Assignment.ValidUntil)
		defer cancel()
		if confirmed.Err() != nil {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		fact, err := entry.readInitial(confirmed, req.Key)
		if err != nil {
			return struct{}{}, err
		}
		deadline, _ := confirmed.Deadline()
		if deadline.Before(fact.ValidUntil) {
			fact.ValidUntil = deadline.UTC()
		}
		reply, err := joinInitialDatabaseBinding(req, entry.publicationID, report, fact, started)
		if err != nil {
			return struct{}{}, err
		}
		wire, err := json.Marshal(reply)
		if err != nil || len(wire) > kindidentity.BaoDatabaseInitialBindingLimit {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		now := time.Now()
		if s.current != entry || !entry.active() || confirmed.Err() != nil || !reply.Valid(req, started, now) || !providerProbePeer(d.peer, r.TLS, now) {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		response := http.NewResponseController(w)
		if err := response.SetWriteDeadline(fact.ValidUntil); err != nil {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
		committed = true
		if _, err := w.Write(wire); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, response.Flush()
	})
	if err != nil && !committed {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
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
