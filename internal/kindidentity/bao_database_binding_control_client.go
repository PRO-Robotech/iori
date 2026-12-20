// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// DatabaseBindingControlSource sends an intent or reads its result under the
// same nonce and deadline. Every retry carries the same canonical request.
type DatabaseBindingControlSource func(context.Context, DatabaseBindingControlRequest) (*DatabaseBindingControlResult, error)

func NewDatabaseBindingControlSource(installation string, transport ownerhttp.Config) (DatabaseBindingControlSource, error) {
	client, _, err := newInstalledDatabaseDirectoryClient(transport, DatabaseWriterDirectoryClientURI,
		DatabaseBindingControlRequestPath, DatabaseBindingControlLimit)
	if err != nil || !jwsv1.ValidID(installation) {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context, request DatabaseBindingControlRequest) (*DatabaseBindingControlResult, error) {
		if ctx == nil || ctx.Err() != nil || request.Key.Scope.InstallationID != installation || !request.Valid(time.Now()) {
			return nil, dborderowner.ErrDenied
		}
		ctx, stop := context.WithDeadline(ctx, request.Deadline)
		defer stop()
		wire, err := json.Marshal(request)
		if err != nil || len(wire) > DatabaseBindingControlLimit {
			return nil, dborderowner.ErrDenied
		}
		for ctx.Err() == nil {
			raw, status, err := client.PostStatus(ctx, wire)
			if err == nil && status == http.StatusOK {
				var reply DatabaseBindingControlResponse
				if !decodeBaoDatabaseControllerPacket(raw, &reply) || reply.Nonce != request.Nonce {
					return nil, dborderowner.ErrDenied
				}
				if reply.Result != nil {
					if ctx.Err() != nil || !reply.Result.ValidFor(request, time.Now()) {
						return nil, dborderowner.ErrDenied
					}
					return reply.Result, nil
				}
			} else if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
				return nil, dborderowner.ErrDenied
			}
			delay := 100 * time.Millisecond
			if status == http.StatusOK && err == nil {
				delay = 25 * time.Millisecond
			}
			waitDatabaseBindingControl(ctx, delay)
		}
		return nil, dborderowner.ErrUnavailable
	}, nil
}

type DatabaseBindingControlWorker struct {
	claim    *ownerhttp.Client
	complete *ownerhttp.Client
	request  DatabaseBindingControlClaimRequest
}

func NewDatabaseBindingControlWorker(installation string, transport ownerhttp.Config) (*DatabaseBindingControlWorker, error) {
	holder, err := uuid.NewRandom()
	if err != nil || !jwsv1.ValidID(installation) {
		return nil, dborderowner.ErrInvalid
	}
	claim, _, err := newDatabaseEnrollmentDirectoryClient(transport, DatabaseBindingControlClaimPath, DatabaseBindingControlLimit)
	if err != nil {
		return nil, err
	}
	complete, _, err := newDatabaseEnrollmentDirectoryClient(transport, DatabaseBindingControlCompletePath, DatabaseBindingControlLimit)
	if err != nil {
		return nil, err
	}
	return &DatabaseBindingControlWorker{claim: claim, complete: complete,
		request: DatabaseBindingControlClaimRequest{Version: 1, InstallationID: installation, Holder: holder.String()}}, nil
}

func (c *DatabaseBindingControlWorker) Claim(ctx context.Context) (*DatabaseBindingControlRequest, error) {
	var reply DatabaseBindingControlClaimResponse
	if err := postBaoDatabaseControllerPacket(ctx, c.claim, c.request, &reply); err != nil || reply.Request != c.request {
		return nil, dborderowner.ErrUnavailable
	}
	if reply.Claim != nil && (reply.Claim.Key.Scope.InstallationID != c.request.InstallationID || !reply.Claim.Valid(time.Now())) {
		return nil, dborderowner.ErrDenied
	}
	return reply.Claim, nil
}

func (c *DatabaseBindingControlWorker) Complete(ctx context.Context, q DatabaseBindingControlRequest, result DatabaseBindingControlResult) error {
	ctx, stop := context.WithDeadline(ctx, result.ValidUntil)
	defer stop()
	request := DatabaseBindingControlCompletion{Claim: c.request, Nonce: q.Nonce, Result: result}
	for ctx.Err() == nil && result.ValidFor(q, time.Now()) {
		var reply DatabaseBindingControlCompletionResponse
		if err := postBaoDatabaseControllerPacket(ctx, c.complete, request, &reply); err == nil {
			if reply.Claim != request.Claim || reply.Nonce != request.Nonce {
				return dborderowner.ErrDenied
			}
			return nil
		}
		waitDatabaseBindingControl(ctx, 100*time.Millisecond)
	}
	return dborderowner.ErrUnavailable
}

func waitDatabaseBindingControl(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
