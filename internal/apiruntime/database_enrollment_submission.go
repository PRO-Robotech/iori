// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (a *databaseEnrollmentAuthority) witness(ctx context.Context, raw []byte) (kindidentity.DatabaseEnrollmentWitnessResponse, int, time.Time) {
	var none kindidentity.DatabaseEnrollmentWitnessResponse
	var request kindidentity.DatabaseEnrollmentWitnessRequest
	if !kindidentity.DecodeDatabaseEnrollmentWitnessPacket(raw, &request) || !request.Valid() {
		return none, http.StatusBadRequest, time.Time{}
	}
	if request.Scope.InstallationID != a.installation {
		return none, http.StatusForbidden, time.Time{}
	}
	if a.readWitness == nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	observed, err := a.readWitness(ctx, request.Scope, request.Generation)
	var witness kindidentity.BaoDatabaseFoundationAuditWitness
	if err != nil || len(observed) == 0 || len(observed) > store.DatabaseEnrollmentWitnessLimit ||
		json.Unmarshal(observed, &witness) != nil || ctx.Err() != nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	canonical, err := json.Marshal(witness)
	if err != nil || !bytes.Equal(observed, canonical) {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	current, _, err := a.observe(ctx, request.Scope)
	reply := kindidentity.DatabaseEnrollmentWitnessResponse{Request: request, Witness: witness}
	now := time.Now()
	if err != nil || current.EnrollmentGeneration != request.Generation || !witness.MatchesCurrentAssignment(a.openBaoSPKI, current, now) ||
		!reply.Valid(request, now) || ctx.Err() != nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	until := current.ValidUntil
	if audit := witness.ValidUntil(); audit.Before(until) {
		until = audit
	}
	return reply, http.StatusOK, until
}

func (a *databaseEnrollmentAuthority) report(ctx context.Context, raw []byte) (kindidentity.BaoDatabaseEnrollmentSubmission, int, time.Time) {
	var none kindidentity.BaoDatabaseEnrollmentSubmission
	var request kindidentity.BaoDatabaseEnrollmentReportRequest
	if !kindidentity.DecodeBaoDatabaseEnrollmentReportPacket(raw, &request) || !request.Valid(time.Now()) ||
		request.Version != kindidentity.DatabaseEnrollmentKubernetesVersion {
		return none, http.StatusBadRequest, time.Time{}
	}
	scope, generation := request.Receipt.Scope, request.Receipt.Generation
	if scope.InstallationID != a.installation || request.OpenBaoServerSPKISHA256 != a.openBaoSPKI {
		return none, http.StatusForbidden, time.Time{}
	}
	ctx, cancel := context.WithDeadline(ctx, request.Assignment.ValidUntil)
	defer cancel()
	fact, _, err := a.observe(ctx, scope)
	if err != nil || fact.EnrollmentGeneration != generation || !request.MatchesCurrentAssignment(fact) || ctx.Err() != nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	until, _ := ctx.Deadline()
	if fact.ValidUntil.Before(until) {
		until = fact.ValidUntil
	}
	witness := request.FoundationAudit
	// PostgreSQL stores timestamps at microsecond precision. Round down so
	// persistence never extends the independently observed audit window.
	witness.ObservedAt = witness.ObservedAt.Truncate(time.Microsecond)
	encoded, err := json.Marshal(witness)
	if err != nil || a.submitReport == nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	err = a.submitReport(ctx, store.DatabaseEnrollmentWitness{InstallationID: scope.InstallationID, Address: scope.Address,
		EnrollmentGeneration: generation, AssignmentGeneration: fact.AssignmentGeneration, Revision: fact.AssignmentRevision,
		ReceiptSHA256: witness.ReceiptSHA256, Nonce: witness.ReportNonce, ObservedAt: witness.ObservedAt,
		SubmitUntil: until, WALGeneration: fact.WALGeneration, Available: witness.Available, Payload: encoded})
	if errors.Is(err, store.ErrDatabaseEnrollmentWitnessConflict) {
		return none, http.StatusConflict, time.Time{}
	}
	if err != nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	current, _, err := a.observe(ctx, scope)
	if err != nil || !request.MatchesCurrentAssignment(current) || ctx.Err() != nil {
		return none, http.StatusServiceUnavailable, time.Time{}
	}
	if current.ValidUntil.Before(until) {
		until = current.ValidUntil
	}
	return request.Submission(), http.StatusOK, until
}
