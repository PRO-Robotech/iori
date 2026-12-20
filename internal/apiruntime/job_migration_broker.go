// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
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

type migrationBrokerWorkJournal interface {
	Submit(context.Context, json.RawMessage) error
	Read(context.Context, json.RawMessage) (*store.MigrationBrokerWork, error)
	Claim(context.Context, string, string) (*store.MigrationBrokerWork, error)
	ReadClaim(context.Context, json.RawMessage, string, string) (*store.MigrationBrokerWork, error)
	Complete(context.Context, json.RawMessage, string, string, json.RawMessage) error
}

type migrationBrokerWorkAuthority struct {
	recipientUID string
	journal      migrationBrokerWorkJournal
	lease        dbordereffect.ReadCNPGMigrationLease
	approval     ed25519.PublicKey
	peer         func(context.Context, *tls.ConnectionState) (bool, error)
	slots        chan struct{}
}

func (a migrationBrokerWorkAuthority) mount(server *http.Server) {
	base := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case kindidentity.JobMigrationBrokerIntentPath, kindidentity.JobMigrationBrokerClaimPath,
			kindidentity.JobMigrationBrokerLeasePath, kindidentity.JobMigrationBrokerCompletePath:
			a.ServeHTTP(w, r)
		default:
			base.ServeHTTP(w, r)
		}
	})
}

func (a migrationBrokerWorkAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveCNPGMigrationObservation(w, r, kindidentity.JobMigrationBrokerPacketLimit, a.slots, a.peer,
		func(holder bool) bool { return holder == (r.URL.Path != kindidentity.JobMigrationBrokerIntentPath) },
		func(ctx context.Context, raw []byte, _ bool) (any, int, time.Time) {
			result, until, err := a.dispatch(ctx, r.URL.Path, raw)
			if errors.Is(err, store.ErrMigrationBrokerWorkConflict) {
				return nil, http.StatusConflict, time.Time{}
			}
			if err != nil {
				return nil, jobMigrationObservationStatus(err), time.Time{}
			}
			return result, http.StatusOK, until
		})
}

func (a migrationBrokerWorkAuthority) dispatch(ctx context.Context, path string, raw []byte) (any, time.Time, error) {
	switch path {
	case kindidentity.JobMigrationBrokerIntentPath:
		return a.intent(ctx, raw)
	case kindidentity.JobMigrationBrokerClaimPath:
		return a.claim(ctx, raw)
	case kindidentity.JobMigrationBrokerLeasePath:
		var work kindidentity.JobMigrationBrokerWork
		if !kindidentity.DecodeJobMigrationBrokerPacket(raw, &work) {
			return nil, time.Time{}, dborderowner.ErrInvalid
		}
		if _, err := a.confirmClaim(ctx, work); err != nil {
			return nil, time.Time{}, err
		}
		return kindidentity.JobMigrationBrokerLeaseReply{Worker: work.Worker, Claim: work.Claim, Lease: work.Intent.Lease}, work.Until, nil
	case kindidentity.JobMigrationBrokerCompletePath:
		return a.complete(ctx, raw)
	default:
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
}

func (a migrationBrokerWorkAuthority) admissible(i kindidentity.JobMigrationBrokerIntent, now time.Time) bool {
	return i.Valid(now) && i.RecipientUID == a.recipientUID && (i.Permit == nil || i.Permit.ValidForLease(a.approval, i.Lease.Request, now))
}

func (a migrationBrokerWorkAuthority) current(ctx context.Context, expected dbordereffect.CNPGMigrationLeaseRecord,
	allowIssued bool,
) (dbordereffect.CNPGMigrationLeaseRecord, error) {
	var empty dbordereffect.CNPGMigrationLeaseRecord
	record, err := a.lease(ctx, expected.Request)
	if ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if err != nil {
		return empty, err
	}
	if !record.Valid() || record.Request != expected.Request {
		return empty, dborderowner.ErrDenied
	}
	if record == expected || (allowIssued && expected.Phase == dbordereffect.CNPGMigrationReserved &&
		record.Phase == dbordereffect.CNPGMigrationIssued && record.Version == expected.Version+1) {
		return record, nil
	}
	return empty, dborderowner.ErrDenied
}

func (a migrationBrokerWorkAuthority) intent(ctx context.Context, raw []byte) (any, time.Time, error) {
	var request kindidentity.JobMigrationBrokerIntent
	if !kindidentity.DecodeJobMigrationBrokerPacket(raw, &request) || !a.admissible(request, time.Now()) {
		return nil, time.Time{}, dborderowner.ErrDenied
	}
	lease, err := a.current(ctx, request.Lease, true)
	if err != nil {
		return nil, time.Time{}, err
	}
	until, _ := ctx.Deadline()
	if request.Operation == kindidentity.JobMigrationBrokerIssue && lease.Request.ExpiresAt.Before(until) {
		until = lease.Request.ExpiresAt
	}
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	row, err := a.journal.Read(ctx, raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	response := kindidentity.JobMigrationBrokerIntentReply{Intent: request}
	if row == nil {
		if err := a.journal.Submit(ctx, raw); err != nil {
			if errors.Is(err, store.ErrMigrationBrokerWorkConflict) {
				return nil, time.Time{}, dborderowner.ErrUnavailable
			}
			return nil, time.Time{}, err
		}
		return response, until, nil
	}
	var saved kindidentity.JobMigrationBrokerIntent
	if err := json.Unmarshal(row.Intent, &saved); err != nil || !request.Matches(saved) {
		return nil, time.Time{}, dborderowner.ErrUnavailable
	}
	if len(row.Result) == 0 {
		return response, until, nil
	}
	var result kindidentity.JobMigrationBrokerResult
	if err := json.Unmarshal(row.Result, &result); err != nil || !result.Valid(saved) {
		return nil, time.Time{}, dborderowner.ErrUnavailable
	}
	after, err := a.current(ctx, request.Lease, true)
	if err != nil {
		return nil, time.Time{}, err
	}
	if after.Phase == dbordereffect.CNPGMigrationIssued && (result.SQL == nil || !result.SQL.ConfirmedLease(after)) {
		return nil, time.Time{}, dborderowner.ErrDenied
	}
	response.Result = &result
	return response, until, nil
}

func (a migrationBrokerWorkAuthority) claim(ctx context.Context, raw []byte) (any, time.Time, error) {
	var request kindidentity.JobMigrationBrokerClaim
	if !kindidentity.DecodeJobMigrationBrokerPacket(raw, &request) || !request.Valid() {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	row, err := a.journal.Claim(ctx, request.Worker, request.Challenge)
	if err != nil {
		return nil, time.Time{}, err
	}
	until, _ := ctx.Deadline()
	response := kindidentity.JobMigrationBrokerClaimReply{Claim: request}
	if row == nil {
		return response, until, nil
	}
	work := kindidentity.JobMigrationBrokerWork{Worker: row.Worker, Claim: row.Claim, Until: row.ClaimUntil}
	if err := json.Unmarshal(row.Intent, &work.Intent); err != nil || work.Worker != request.Worker || work.Claim != request.Challenge ||
		!work.Valid(time.Now()) || !a.admissible(work.Intent, time.Now()) {
		return nil, time.Time{}, dborderowner.ErrUnavailable
	}
	if _, err := a.current(ctx, work.Intent.Lease, false); err != nil {
		return nil, time.Time{}, err
	}
	response.Work = &work
	return response, until, nil
}

func (a migrationBrokerWorkAuthority) confirmClaim(ctx context.Context, work kindidentity.JobMigrationBrokerWork) (json.RawMessage, error) {
	if !work.Valid(time.Now()) || !a.admissible(work.Intent, time.Now()) {
		return nil, dborderowner.ErrDenied
	}
	intent, err := json.Marshal(work.Intent)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	row, err := a.journal.ReadClaim(ctx, intent, work.Worker, work.Claim)
	if err != nil {
		return nil, err
	}
	if row == nil || row.Worker != work.Worker || row.Claim != work.Claim || !row.ClaimUntil.Equal(work.Until) {
		return nil, dborderowner.ErrDenied
	}
	if _, err := a.current(ctx, work.Intent.Lease, false); err != nil {
		return nil, err
	}
	return intent, nil
}

func (a migrationBrokerWorkAuthority) complete(ctx context.Context, raw []byte) (any, time.Time, error) {
	var payload kindidentity.JobMigrationBrokerCompletion
	if !kindidentity.DecodeJobMigrationBrokerPacket(raw, &payload) || !payload.Result.Valid(payload.Work.Intent) {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	ctx, stop := context.WithDeadline(ctx, payload.Work.Until)
	defer stop()
	intent, err := a.confirmClaim(ctx, payload.Work)
	if err != nil {
		return nil, time.Time{}, err
	}
	result, err := json.Marshal(payload.Result)
	if err != nil {
		return nil, time.Time{}, dborderowner.ErrInvalid
	}
	if err := a.journal.Complete(ctx, intent, payload.Work.Worker, payload.Work.Claim, result); err != nil {
		return nil, time.Time{}, err
	}
	return kindidentity.JobMigrationBrokerAck{Worker: payload.Work.Worker, Claim: payload.Work.Claim}, payload.Work.Until, nil
}
