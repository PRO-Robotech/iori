// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

type databasePublicationActivationStorage struct {
	record func(context.Context, store.DatabasePublicationActivation, bool) (bool, error)
	pull   func(context.Context, dborderowner.Scope, string) ([]byte, error)
}

func (a *databaseEnrollmentAuthority) recordActivation(ctx context.Context, raw []byte, complete bool) (any, int, time.Time) {
	var request kindidentity.BaoDatabasePublicationActivationRequest
	if !kindidentity.DecodeBaoDatabasePublicationActivationPacket(raw, &request) || !request.Valid(time.Now()) {
		return nil, http.StatusBadRequest, time.Time{}
	}
	receipt := request.Receipt
	scope, assignment := receipt.Key.Scope, receipt.Assignment
	if scope.InstallationID != a.installation || receipt.Data.Pin.ServerSPKISHA256 != a.openBaoSPKI {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.activation.record == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, assignment.ValidUntil)
	defer stop()
	until, err := a.currentActivation(ctx, receipt)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop = context.WithDeadline(ctx, until)
	defer stop()
	payload, err := json.Marshal(receipt)
	if err != nil || len(payload) > store.DatabasePublicationActivationLimit {
		return nil, http.StatusBadRequest, time.Time{}
	}
	completed, err := a.activation.record(ctx, store.DatabasePublicationActivation{InstallationID: scope.InstallationID,
		Address: scope.Address, RequestID: receipt.Key.RequestID, EnrollmentGeneration: assignment.EnrollmentGeneration,
		WriterSessionID: assignment.WriterSessionID, AssignmentGeneration: assignment.AssignmentGeneration,
		Revision: assignment.AssignmentRevision, WALGeneration: assignment.WALGeneration, ObservedAt: assignment.ObservedAt,
		ExpiresAt: assignment.ValidUntil, Payload: payload}, complete)
	if errors.Is(err, store.ErrDatabasePublicationActivationConflict) {
		return nil, http.StatusConflict, time.Time{}
	}
	if err != nil || (complete && !completed) || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	if completed {
		// Reading a committed result still requires the exact current assignment,
		// including authorization and the current role pair after WAL confirmation.
		current, err := a.currentActivation(ctx, receipt)
		if err != nil {
			return nil, http.StatusServiceUnavailable, time.Time{}
		}
		if current.Before(until) {
			until = current
		}
	}
	return request.Response(payload, completed), http.StatusOK, until
}

func (a *databaseEnrollmentAuthority) pullActivation(ctx context.Context, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabasePublicationActivationPullRequest
	if !kindidentity.DecodeBaoDatabasePublicationActivationPacket(raw, &request) || !request.Valid() {
		return nil, http.StatusBadRequest, time.Time{}
	}
	if request.Scope.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.activation.pull == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	payload, err := a.activation.pull(ctx, request.Scope, request.WriterSessionID)
	if err != nil || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply := kindidentity.DatabasePublicationActivationPullResponse{Request: request}
	if len(payload) == 0 {
		until, _ := ctx.Deadline()
		return reply, http.StatusOK, until
	}
	var receipt kindidentity.BaoDatabasePublicationReceipt
	if len(payload) > store.DatabasePublicationActivationLimit ||
		!kindidentity.DecodeBaoDatabasePublicationActivationPacket(payload, &receipt) || !receipt.ValidActivation(time.Now()) ||
		receipt.Key.Scope != request.Scope || receipt.Assignment.WriterSessionID != request.WriterSessionID ||
		receipt.Data.Pin.ServerSPKISHA256 != a.openBaoSPKI {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, receipt.Assignment.ValidUntil)
	defer stop()
	until, err := a.currentActivation(ctx, receipt)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply.Receipt = &receipt
	return reply, http.StatusOK, until
}

func (a *databaseEnrollmentAuthority) currentActivation(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt) (time.Time, error) {
	current, keys, err := a.observe(ctx, receipt.Key.Scope)
	if err != nil || !slices.Contains(keys, receipt.Key) || !receipt.MatchesActivationAssignment(current, time.Now()) || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	until := receipt.Assignment.ValidUntil
	if current.ValidUntil.Before(until) {
		until = current.ValidUntil
	}
	return until, nil
}
