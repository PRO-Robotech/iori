// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

type migrationJobObservationJournal interface {
	Submit(context.Context, store.MigrationJobObservationRecord) error
	Read(context.Context, string) (*store.MigrationJobObservationRecord, error)
	Claim(context.Context, string) (*store.MigrationJobObservationRecord, error)
	Complete(context.Context, store.MigrationJobObservationRecord) error
}

type migrationJobObservationAuthority struct {
	journal  migrationJobObservationJournal
	lease    dbordereffect.ReadCNPGMigrationLease
	approval ed25519.PublicKey
	peer     func(context.Context, *tls.ConnectionState) (bool, error)
	slots    chan struct{}
}

func (a migrationJobObservationAuthority) mount(server *http.Server) {
	base := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case kindidentity.JobMigrationObservationPath, kindidentity.JobMigrationObservationClaimPath, kindidentity.JobMigrationObservationCompletePath:
			a.ServeHTTP(w, r)
		default:
			base.ServeHTTP(w, r)
		}
	})
}

func (a migrationJobObservationAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveCNPGMigrationObservation(w, r, kindidentity.JobMigrationObservationLimit, a.slots, a.peer,
		func(holder bool) bool { return holder == (r.URL.Path == kindidentity.JobMigrationObservationPath) },
		func(ctx context.Context, raw []byte, _ bool) (any, int, time.Time) {
			result, until, err := a.dispatch(ctx, r.URL.Path, raw)
			if err != nil {
				return nil, jobMigrationObservationStatus(err), time.Time{}
			}
			return result, http.StatusOK, until
		})
}

func (a migrationJobObservationAuthority) dispatch(ctx context.Context, path string, raw []byte) (any, time.Time, error) {
	switch path {
	case kindidentity.JobMigrationObservationPath:
		return a.observe(ctx, raw)
	case kindidentity.JobMigrationObservationClaimPath:
		return a.claim(ctx, raw)
	case kindidentity.JobMigrationObservationCompletePath:
		return a.complete(ctx, raw)
	default:
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
}

func (a migrationJobObservationAuthority) confirm(ctx context.Context, expected dbordereffect.CNPGMigrationLeaseRecord) error {
	current, err := a.lease(ctx, expected.Request)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if !current.Valid() || current != expected || !time.Now().Before(current.Request.ExpiresAt) {
		return dborderowner.ErrDenied
	}
	return nil
}

func (a migrationJobObservationAuthority) observe(ctx context.Context, raw []byte) (any, time.Time, error) {
	var packet kindidentity.JobMigrationObservationPacket
	if !kindidentity.DecodeJobMigrationObservationPacket(raw, &packet) || !packet.Request.Valid(time.Now()) {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	request := packet.Request
	if request.Job() != packet.Permit.Approval.Target.Job || !packet.Permit.ValidForLease(a.approval, request.Lease.Request, time.Now()) {
		return nil, time.Time{}, dborderowner.ErrDenied
	}
	ctx, stop := context.WithDeadline(ctx, request.Deadline)
	defer stop()
	if err := a.confirm(ctx, request.Lease); err != nil {
		return nil, time.Time{}, err
	}
	selector, err := json.Marshal(request)
	if err != nil || len(selector) > 8192 {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	reply := kindidentity.JobMigrationObservationResponse{Request: request}
	row, err := a.journal.Read(ctx, request.Nonce)
	if err != nil {
		return nil, time.Time{}, err
	}
	if row == nil {
		err := a.journal.Submit(ctx, store.MigrationJobObservationRecord{
			Nonce: request.Nonce, RequestedAt: request.StartedAt, Deadline: request.Deadline, Request: selector,
		})
		if errors.Is(err, store.ErrMigrationJobObservationConflict) {
			return nil, time.Time{}, dborderowner.ErrUnavailable
		}
		return reply, request.Deadline, err
	}
	if !bytes.Equal(row.Request, selector) || !matchesJobObservationRecord(request, *row) {
		return nil, time.Time{}, store.ErrMigrationJobObservationConflict
	}
	if len(row.Result) == 0 {
		return reply, request.Deadline, nil
	}
	var result kindidentity.JobMigrationObservationResult
	if !kindidentity.DecodeJobMigrationObservationPacket(row.Result, &result) || !result.Valid(request, row.Worker, time.Now()) ||
		!result.ValidUntil.Equal(row.ValidUntil) || row.ClaimedAt.IsZero() || result.ObservedAt.Before(row.ClaimedAt) {
		return nil, time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, stop = context.WithDeadline(ctx, result.ValidUntil)
	defer stop()
	if err := a.confirm(ctx, request.Lease); err != nil {
		return nil, time.Time{}, err
	}
	confirmed, err := a.journal.Read(ctx, request.Nonce)
	if err != nil || confirmed == nil || confirmed.Worker != row.Worker || !bytes.Equal(confirmed.Request, row.Request) ||
		!bytes.Equal(confirmed.Result, row.Result) || !confirmed.ValidUntil.Equal(row.ValidUntil) || ctx.Err() != nil {
		return nil, time.Time{}, dborderowner.ErrUnavailable
	}
	reply.Result = &result
	return reply, result.ValidUntil, nil
}

func (a migrationJobObservationAuthority) claim(ctx context.Context, raw []byte) (any, time.Time, error) {
	var request kindidentity.JobMigrationObservationClaim
	if !kindidentity.DecodeJobMigrationObservationPacket(raw, &request) || !request.Valid() {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	row, err := a.journal.Claim(ctx, request.Worker)
	if err != nil {
		return nil, time.Time{}, err
	}
	reply := kindidentity.JobMigrationObservationClaimResponse{Claim: request}
	if row == nil {
		until, _ := ctx.Deadline()
		return reply, until, nil
	}
	var exact kindidentity.JobMigrationObservationRequest
	if row.Worker != request.Worker || row.ClaimedAt.IsZero() ||
		!kindidentity.DecodeJobMigrationObservationPacket(row.Request, &exact) || !exact.Valid(time.Now()) ||
		!matchesJobObservationRecord(exact, *row) {
		return nil, time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, stop := context.WithDeadline(ctx, exact.Deadline)
	defer stop()
	if err := a.confirm(ctx, exact.Lease); err != nil {
		return nil, time.Time{}, err
	}
	reply.Request = &exact
	return reply, exact.Deadline, nil
}

func (a migrationJobObservationAuthority) complete(ctx context.Context, raw []byte) (any, time.Time, error) {
	var packet kindidentity.JobMigrationObservationComplete
	if !kindidentity.DecodeJobMigrationObservationPacket(raw, &packet) ||
		!packet.Result.Valid(packet.Request, packet.Result.Worker, time.Now()) {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	request, result := packet.Request, packet.Result
	ctx, stop := context.WithDeadline(ctx, result.ValidUntil)
	defer stop()
	if err := a.confirm(ctx, request.Lease); err != nil {
		return nil, time.Time{}, err
	}
	q, qErr := json.Marshal(request)
	body, err := json.Marshal(result)
	if qErr != nil || err != nil || len(q) > 8192 || len(body) > 4096 {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	record := store.MigrationJobObservationRecord{Nonce: request.Nonce, Worker: result.Worker, Request: q,
		Result: body, ValidUntil: result.ValidUntil}
	if err := a.journal.Complete(ctx, record); err != nil {
		return nil, time.Time{}, err
	}
	if err := a.confirm(ctx, request.Lease); err != nil {
		return nil, time.Time{}, err
	}
	return kindidentity.JobMigrationObservationAcknowledgment{Nonce: request.Nonce, Worker: result.Worker}, result.ValidUntil, nil
}

func matchesJobObservationRecord(q kindidentity.JobMigrationObservationRequest, r store.MigrationJobObservationRecord) bool {
	return r.Nonce == q.Nonce && r.RequestedAt.Equal(q.StartedAt) && r.Deadline.Equal(q.Deadline)
}

func jobMigrationObservationStatus(err error) int {
	switch {
	case errors.Is(err, dborderowner.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, dborderowner.ErrDenied):
		return http.StatusForbidden
	case errors.Is(err, store.ErrMigrationJobObservationConflict):
		return http.StatusConflict
	default:
		return http.StatusServiceUnavailable
	}
}
