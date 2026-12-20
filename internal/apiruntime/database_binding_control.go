// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

type databaseBindingControlStorage struct {
	submit   func(context.Context, store.DatabaseBindingControl) error
	read     func(context.Context, string, string) (*store.DatabaseBindingControl, error)
	claim    func(context.Context, string, string) (*store.DatabaseBindingControl, error)
	complete func(context.Context, store.DatabaseBindingControl) error
}

func newDatabaseBindingControlStorage(pool *pgxpool.Pool, wal store.WALAuthority, directory *dborderowner.ScopeEnrollmentDirectory) databaseBindingControlStorage {
	lock := func(item store.DatabaseBindingControl) func(context.Context, pgx.Tx) error {
		return func(ctx context.Context, tx pgx.Tx) error {
			scope := dborderowner.Scope{InstallationID: item.InstallationID, Address: item.Address}
			return directory.LockCurrentPair(ctx, tx, scope, item.EnrollmentGeneration)
		}
	}
	return databaseBindingControlStorage{
		submit: func(ctx context.Context, item store.DatabaseBindingControl) error {
			return store.SubmitDatabaseBindingControl(ctx, pool, wal, item, lock(item))
		},
		read: func(ctx context.Context, installation, nonce string) (*store.DatabaseBindingControl, error) {
			return store.ReadDatabaseBindingControl(ctx, pool, wal, installation, nonce)
		},
		claim: func(ctx context.Context, installation, holder string) (*store.DatabaseBindingControl, error) {
			return store.ClaimDatabaseBindingControl(ctx, pool, wal, installation, holder)
		},
		complete: func(ctx context.Context, item store.DatabaseBindingControl) error {
			return store.CompleteDatabaseBindingControl(ctx, pool, wal, item, lock(item))
		},
	}
}

func isDatabaseBindingControlPath(path string) bool {
	switch path {
	case kindidentity.DatabaseBindingControlRequestPath, kindidentity.DatabaseBindingControlClaimPath, kindidentity.DatabaseBindingControlCompletePath:
		return true
	default:
		return false
	}
}

func (a *databaseEnrollmentAuthority) bindingControlRequest(ctx context.Context, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabaseBindingControlRequest
	if !kindidentity.DecodeDatabaseBindingControl(raw, &request) || !request.Valid(time.Now()) {
		return nil, http.StatusBadRequest, time.Time{}
	}
	scope := request.Key.Scope
	if scope.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.bindingControl.read == nil || a.bindingControl.submit == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, request.Deadline)
	defer stop()
	exact, err := json.Marshal(request)
	if err != nil || !bytes.Equal(raw, exact) {
		return nil, http.StatusBadRequest, time.Time{}
	}
	record, err := a.bindingControl.read(ctx, a.installation, request.Nonce)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply := kindidentity.DatabaseBindingControlResponse{Nonce: request.Nonce}
	if record == nil {
		fact, err := a.currentBindingControl(ctx, request, nil)
		if err != nil {
			return nil, http.StatusServiceUnavailable, time.Time{}
		}
		submit, done := context.WithDeadline(ctx, fact.ValidUntil)
		defer done()
		err = a.bindingControl.submit(submit, store.DatabaseBindingControl{InstallationID: a.installation, Address: scope.Address,
			Nonce: request.Nonce, EnrollmentGeneration: fact.EnrollmentGeneration, AssignmentGeneration: fact.AssignmentGeneration,
			Revision: fact.AssignmentRevision, WALGeneration: fact.WALGeneration, RequestedAt: request.StartedAt,
			Deadline: request.Deadline, Request: exact})
		if err != nil {
			return nil, databaseBindingControlError(err), time.Time{}
		}
		return reply, http.StatusOK, fact.ValidUntil
	}
	if record.Address != scope.Address || !bytes.Equal(record.Request, exact) {
		return nil, http.StatusConflict, time.Time{}
	}
	if len(record.Result) == 0 {
		return reply, http.StatusOK, record.Deadline
	}
	var result kindidentity.DatabaseBindingControlResult
	if !kindidentity.DecodeDatabaseBindingControl(record.Result, &result) || !validDatabaseBindingControlResult(request, result, record) {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop = context.WithDeadline(ctx, record.ResultUntil)
	defer stop()
	fact, err := a.currentBindingControl(ctx, request, record)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop = context.WithDeadline(ctx, fact.ValidUntil)
	defer stop()
	latest, err := a.bindingControl.read(ctx, a.installation, request.Nonce)
	if err != nil || latest == nil || latest.Holder != record.Holder || !latest.ResultUntil.Equal(record.ResultUntil) ||
		!bytes.Equal(latest.Request, record.Request) || !bytes.Equal(latest.Result, record.Result) || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply.Result = &result
	return reply, http.StatusOK, fact.ValidUntil
}

func (a *databaseEnrollmentAuthority) claimBindingControl(ctx context.Context, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabaseBindingControlClaimRequest
	if !kindidentity.DecodeDatabaseBindingControl(raw, &request) || !request.Valid() {
		return nil, http.StatusBadRequest, time.Time{}
	}
	if request.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.bindingControl.claim == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	record, err := a.bindingControl.claim(ctx, a.installation, request.Holder)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply := kindidentity.DatabaseBindingControlClaimResponse{Request: request}
	if record == nil {
		until, _ := ctx.Deadline()
		return reply, http.StatusOK, until
	}
	work, valid := bindingControlStoredRequest(a.installation, record)
	if !valid || record.Holder != request.Holder {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, record.Deadline)
	defer stop()
	fact, err := a.currentBindingControl(ctx, work, record)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply.Claim = &work
	return reply, http.StatusOK, minBindingControlTime(fact.ValidUntil, record.Deadline)
}

func (a *databaseEnrollmentAuthority) completeBindingControl(ctx context.Context, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabaseBindingControlCompletion
	if !kindidentity.DecodeDatabaseBindingControl(raw, &request) || !request.Claim.Valid() || !jwsv1.ValidJTI(request.Nonce) {
		return nil, http.StatusBadRequest, time.Time{}
	}
	if request.Claim.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.bindingControl.complete == nil || a.bindingControl.read == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	record, err := a.bindingControl.read(ctx, a.installation, request.Nonce)
	if err != nil || record == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	work, valid := bindingControlStoredRequest(a.installation, record)
	if !valid || record.Holder != request.Claim.Holder || !validDatabaseBindingControlResult(work, request.Result, record) {
		return nil, http.StatusConflict, time.Time{}
	}
	payload, err := json.Marshal(request.Result)
	if err != nil || len(payload) > kindidentity.DatabaseBindingControlLimit {
		return nil, http.StatusBadRequest, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, request.Result.ValidUntil)
	defer stop()
	fact, err := a.currentBindingControl(ctx, work, record)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop = context.WithDeadline(ctx, fact.ValidUntil)
	defer stop()
	record.Result, record.ResultUntil = payload, request.Result.ValidUntil
	if err := a.bindingControl.complete(ctx, *record); err != nil {
		return nil, databaseBindingControlError(err), time.Time{}
	}
	return kindidentity.DatabaseBindingControlCompletionResponse{Claim: request.Claim, Nonce: request.Nonce}, http.StatusOK, fact.ValidUntil
}

func bindingControlStoredRequest(installation string, record *store.DatabaseBindingControl) (kindidentity.DatabaseBindingControlRequest, bool) {
	var request kindidentity.DatabaseBindingControlRequest
	valid := kindidentity.DecodeDatabaseBindingControl(record.Request, &request) && request.Valid(time.Now()) &&
		record.InstallationID == installation && request.Key.Scope.InstallationID == installation &&
		request.Key.Scope.Address == record.Address && request.Nonce == record.Nonce &&
		request.Generation == record.EnrollmentGeneration && !record.ClaimedAt.IsZero() && jwsv1.ValidJTI(record.Holder)
	return request, valid
}

func (a *databaseEnrollmentAuthority) currentBindingControl(ctx context.Context, request kindidentity.DatabaseBindingControlRequest,
	record *store.DatabaseBindingControl,
) (kindidentity.DatabaseEnrollmentConfirmation, error) {
	target, valid := request.Target()
	if !valid || target.ServerSPKI != a.openBaoSPKI || ctx.Err() != nil {
		return kindidentity.DatabaseEnrollmentConfirmation{}, dborderowner.ErrDenied
	}
	current, orders, err := a.observe(ctx, request.Key.Scope)
	if err != nil || ctx.Err() != nil || !slices.Contains(orders, request.Key) || request.Generation != current.EnrollmentGeneration ||
		(record != nil && (record.EnrollmentGeneration != current.EnrollmentGeneration || record.AssignmentGeneration != current.AssignmentGeneration ||
			record.Revision != current.AssignmentRevision || record.WALGeneration != current.WALGeneration)) {
		return kindidentity.DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
	}
	current.ValidUntil = minBindingControlTime(current.ValidUntil, request.Deadline)
	if deadline, ok := ctx.Deadline(); ok {
		current.ValidUntil = minBindingControlTime(current.ValidUntil, deadline)
	}
	return current, nil
}

func validDatabaseBindingControlResult(request kindidentity.DatabaseBindingControlRequest, result kindidentity.DatabaseBindingControlResult,
	record *store.DatabaseBindingControl,
) bool {
	now := time.Now()
	return jwsv1.ValidJTI(record.Holder) && !record.ClaimedAt.IsZero() && now.Before(record.Deadline) &&
		!result.MeasuredAt.Before(record.ClaimedAt) &&
		(record.ResultUntil.IsZero() || (now.Before(record.ResultUntil) && result.ValidUntil.Truncate(time.Microsecond).Equal(record.ResultUntil))) &&
		result.ValidFor(request, now)
}

func minBindingControlTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func databaseBindingControlError(err error) int {
	if errors.Is(err, store.ErrDatabaseBindingControlConflict) {
		return http.StatusConflict
	}
	return http.StatusServiceUnavailable
}
