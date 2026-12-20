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

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

type databasePublicationReadStorage struct {
	submit   func(context.Context, store.DatabasePublicationRead) error
	read     func(context.Context, dborderowner.Scope, string) (*store.DatabasePublicationRead, error)
	claim    func(context.Context, dborderowner.Scope, string) (*store.DatabasePublicationRead, error)
	complete func(context.Context, store.DatabasePublicationRead) error
}

func newDatabasePublicationReadStorage(pool *pgxpool.Pool, wal store.WALAuthority, directory *dborderowner.ScopeEnrollmentDirectory) databasePublicationReadStorage {
	lock := func(item store.DatabasePublicationRead) func(context.Context, pgx.Tx) error {
		return func(ctx context.Context, tx pgx.Tx) error {
			scope := dborderowner.Scope{InstallationID: item.InstallationID, Address: item.Address}
			return directory.LockCurrentPair(ctx, tx, scope, item.EnrollmentGeneration)
		}
	}
	return databasePublicationReadStorage{
		submit: func(ctx context.Context, item store.DatabasePublicationRead) error {
			return store.SubmitDatabasePublicationRead(ctx, pool, wal, item, lock(item))
		},
		read: func(ctx context.Context, scope dborderowner.Scope, nonce string) (*store.DatabasePublicationRead, error) {
			return store.ReadDatabasePublicationRead(ctx, pool, wal, scope.InstallationID, scope.Address, nonce)
		},
		claim: func(ctx context.Context, scope dborderowner.Scope, holder string) (*store.DatabasePublicationRead, error) {
			return store.ClaimDatabasePublicationRead(ctx, pool, wal, scope.InstallationID, scope.Address, holder)
		},
		complete: func(ctx context.Context, item store.DatabasePublicationRead) error {
			return store.CompleteDatabasePublicationRead(ctx, pool, wal, item, lock(item))
		},
	}
}

func databasePublicationReadKind(path string) string {
	switch path {
	case dborderbridge.NativePublicationConfirmationPath:
		return "publication"
	case kindidentity.BaoDatabaseInitialBindingPath:
		return "initial"
	case kindidentity.DatabasePublicationCurrentPath:
		return "current"
	default:
		return ""
	}
}

func (a *databaseEnrollmentAuthority) publicationRead(ctx context.Context, kind string, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabasePublicationReadRequest
	if !kindidentity.DecodeDatabasePublicationReadPacket(raw, &request) || !request.Valid(time.Now()) || request.Kind != kind {
		return nil, http.StatusBadRequest, time.Time{}
	}
	scope := request.Key.Scope
	if scope.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.publicationReads.read == nil || a.publicationReads.submit == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, request.Deadline)
	defer stop()
	reply := kindidentity.DatabasePublicationReadResponse{Request: request}
	record, err := a.publicationReads.read(ctx, scope, request.Nonce)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	if record == nil {
		fact, err := a.currentPublicationRead(ctx, request, nil)
		if err != nil {
			return nil, http.StatusServiceUnavailable, time.Time{}
		}
		submit, stop := context.WithDeadline(ctx, fact.ValidUntil)
		defer stop()
		err = a.publicationReads.submit(submit, store.DatabasePublicationRead{InstallationID: scope.InstallationID, Address: scope.Address,
			Nonce: request.Nonce, EnrollmentGeneration: fact.EnrollmentGeneration, AssignmentGeneration: fact.AssignmentGeneration,
			Revision: fact.AssignmentRevision, WALGeneration: fact.WALGeneration, RequestedAt: request.StartedAt,
			Deadline: request.Deadline, Request: raw})
		if err != nil {
			return nil, publicationReadError(err), time.Time{}
		}
		return reply, http.StatusOK, fact.ValidUntil
	}
	if !bytes.Equal(record.Request, raw) {
		return nil, http.StatusConflict, time.Time{}
	}
	if len(record.Result) == 0 {
		return reply, http.StatusOK, record.Deadline
	}
	var result kindidentity.DatabasePublicationReadResult
	if !time.Now().Before(record.ResultUntil) || !kindidentity.DecodeDatabasePublicationReadPacket(record.Result, &result) || result.WriterSessionID != record.Holder {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop = context.WithDeadline(ctx, record.ResultUntil)
	defer stop()
	until, err := a.checkPublicationReadResult(ctx, request, result, record)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	read, stop := context.WithDeadline(ctx, until)
	defer stop()
	current, err := a.publicationReads.read(read, scope, request.Nonce)
	if err != nil || current == nil || current.Holder != record.Holder || !current.ResultUntil.Equal(record.ResultUntil) ||
		!bytes.Equal(current.Request, record.Request) || !bytes.Equal(current.Result, record.Result) || read.Err() != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply.Result = &result
	return reply, http.StatusOK, until
}

func (a *databaseEnrollmentAuthority) claimPublicationRead(ctx context.Context, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabasePublicationReadClaimRequest
	if !kindidentity.DecodeDatabasePublicationReadPacket(raw, &request) || !request.Valid() {
		return nil, http.StatusBadRequest, time.Time{}
	}
	if request.Scope.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.publicationReads.claim == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	record, err := a.publicationReads.claim(ctx, request.Scope, request.WriterSessionID)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply := kindidentity.DatabasePublicationReadClaimResponse{Request: request}
	if record == nil {
		until, _ := ctx.Deadline()
		return reply, http.StatusOK, until
	}
	var exact kindidentity.DatabasePublicationReadRequest
	if record.Holder != request.WriterSessionID || record.ClaimedAt.IsZero() || !kindidentity.DecodeDatabasePublicationReadPacket(record.Request, &exact) ||
		!exact.Valid(time.Now()) || exact.Key.Scope != request.Scope || exact.Nonce != record.Nonce {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, record.Deadline)
	defer stop()
	assignment, err := a.currentPublicationRead(ctx, exact, record)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	claim := kindidentity.DatabasePublicationReadClaim{Request: exact, Assignment: assignment}
	if !claim.Valid(time.Now()) {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	reply.Claim = &claim
	return reply, http.StatusOK, assignment.ValidUntil
}

func (a *databaseEnrollmentAuthority) completePublicationRead(ctx context.Context, raw []byte) (any, int, time.Time) {
	var request kindidentity.DatabasePublicationReadDoneRequest
	if !kindidentity.DecodeDatabasePublicationReadPacket(raw, &request) || request.Version != 1 || !jwsv1.ValidJTI(request.Nonce) ||
		!request.Request.Valid(time.Now()) || !jwsv1.ValidJTI(request.Result.WriterSessionID) {
		return nil, http.StatusBadRequest, time.Time{}
	}
	query := request.Request
	scope := query.Key.Scope
	if scope.InstallationID != a.installation {
		return nil, http.StatusForbidden, time.Time{}
	}
	if a.publicationReads.complete == nil || a.publicationReads.read == nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	ctx, stop := context.WithDeadline(ctx, query.Deadline)
	defer stop()
	record, err := a.publicationReads.read(ctx, scope, query.Nonce)
	if err != nil || record == nil || record.Holder != request.Result.WriterSessionID {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	exact, err := json.Marshal(query)
	if err != nil || !bytes.Equal(exact, record.Request) {
		return nil, http.StatusConflict, time.Time{}
	}
	until, err := a.checkPublicationReadResult(ctx, query, request.Result, record)
	if err != nil {
		return nil, http.StatusServiceUnavailable, time.Time{}
	}
	if until.After(record.Deadline) {
		until = record.Deadline
	}
	result, err := json.Marshal(request.Result)
	if err != nil {
		return nil, http.StatusBadRequest, time.Time{}
	}
	if record.ResultUntil.IsZero() {
		record.ResultUntil = until
	}
	record.Result = result
	ctx, stop = context.WithDeadline(ctx, until)
	defer stop()
	if err := a.publicationReads.complete(ctx, *record); err != nil {
		return nil, publicationReadError(err), time.Time{}
	}
	return kindidentity.DatabasePublicationReadDoneResponse{Nonce: request.Nonce, IntentNonce: query.Nonce,
		WriterSession: request.Result.WriterSessionID}, http.StatusOK, until
}

func (a *databaseEnrollmentAuthority) currentPublicationRead(ctx context.Context, q kindidentity.DatabasePublicationReadRequest,
	record *store.DatabasePublicationRead,
) (kindidentity.DatabaseEnrollmentConfirmation, error) {
	if q.Migration != nil && q.Migration.Lease != nil {
		if err := a.confirmMigrationPublicationLease(ctx, *q.Migration.Lease); err != nil {
			return kindidentity.DatabaseEnrollmentConfirmation{}, err
		}
	}
	current, orders, err := a.observe(ctx, q.Key.Scope)
	if err != nil || ctx.Err() != nil || !slices.Contains(orders, q.Key) || (q.Generation != "" && q.Generation != current.EnrollmentGeneration) ||
		(record != nil && (record.EnrollmentGeneration != current.EnrollmentGeneration || record.AssignmentGeneration != current.AssignmentGeneration ||
			record.Revision != current.AssignmentRevision || record.WALGeneration != current.WALGeneration)) {
		return kindidentity.DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
	}
	if q.Deadline.Before(current.ValidUntil) {
		current.ValidUntil = q.Deadline
	}
	return current, nil
}

func (a *databaseEnrollmentAuthority) checkPublicationReadResult(ctx context.Context, q kindidentity.DatabasePublicationReadRequest,
	result kindidentity.DatabasePublicationReadResult, record *store.DatabasePublicationRead,
) (time.Time, error) {
	observed, valid := result.Confirmation(q, time.Now())
	if !valid || record.ClaimedAt.IsZero() || (!observed.ObservedAt.IsZero() && observed.ObservedAt.Before(record.ClaimedAt)) ||
		(result.Initial != nil && result.Initial.ServerSPKISHA256 != a.openBaoSPKI) ||
		(result.Publication != nil && result.Publication.Observation.ServerSPKISHA256 != a.openBaoSPKI) {
		return time.Time{}, dborderowner.ErrDenied
	}
	current, err := a.currentPublicationRead(ctx, q, record)
	if err != nil || (!observed.ObservedAt.IsZero() && !samePublicationReadAssignment(observed, current)) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	until, _ := ctx.Deadline()
	for _, limit := range []time.Time{observed.ValidUntil, current.ValidUntil, record.ResultUntil, record.Deadline} {
		if !limit.IsZero() && limit.Before(until) {
			until = limit
		}
	}
	return until, nil
}

func samePublicationReadAssignment(observed, current kindidentity.DatabaseEnrollmentConfirmation) bool {
	observed.ObservedAt, observed.ValidUntil = current.ObservedAt, current.ValidUntil
	return observed == current
}

func publicationReadError(err error) int {
	if errors.Is(err, store.ErrDatabasePublicationReadConflict) {
		return http.StatusConflict
	}
	return http.StatusServiceUnavailable
}
