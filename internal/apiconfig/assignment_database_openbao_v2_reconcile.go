// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// Keep native policy verification separate from the bounded scope reader:
// the latter supplies the live pre-CAS or published evidence via the API.
func (s assignmentOpenBaoV2Authority) reconcile(ctx context.Context) error {
	var workers [2]*kindidentity.DatabaseBindingControlWorker
	for i := range workers {
		worker, err := kindidentity.NewDatabaseBindingControlWorker(s.installation, s.directory)
		if err != nil {
			return err
		}
		workers[i] = worker
	}
	var group errgroup.Group
	for _, worker := range workers {
		group.Go(func() error {
			timer := time.NewTimer(0)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-timer.C:
				}
				request, err := worker.Claim(ctx)
				if err != nil {
					timer.Reset(time.Second)
					continue
				}
				if request == nil {
					timer.Reset(200 * time.Millisecond)
					continue
				}
				result, err := s.bindingControlResult(ctx, *request)
				if err == nil {
					_ = worker.Complete(ctx, *request, result)
				}
				timer.Reset(0)
			}
		})
	}
	return group.Wait()
}

func (s assignmentOpenBaoV2Authority) bindingControlResult(ctx context.Context, request kindidentity.DatabaseBindingControlRequest) (
	kindidentity.DatabaseBindingControlResult, error,
) {
	var none kindidentity.DatabaseBindingControlResult
	if ctx.Err() != nil || request.Key.Scope.InstallationID != s.installation || !request.Valid(time.Now()) {
		return none, dborderowner.ErrDenied
	}
	target, _ := request.Target()
	if !s.allows(target) {
		return none, dborderowner.ErrDenied
	}
	ctx, stop := context.WithDeadline(ctx, request.Deadline)
	defer stop()
	result := kindidentity.DatabaseBindingControlResult{RequestSHA256: request.SHA256()}
	until, _ := ctx.Deadline()
	switch request.Kind {
	case kindidentity.DatabaseBindingAuthorize:
		grant, err := s.authorize(ctx, *request.Authorize, request.WriterSessionID)
		if err == nil {
			result.Grant, until = &grant, grant.ExpiresAt
		} else {
			result.Denied = true
		}
	case kindidentity.DatabaseBindingRevalidate:
		recheckedUntil, err := s.revalidate(ctx, *request.Revalidate)
		if err == nil {
			result.Revalidated, until = true, recheckedUntil
		} else {
			result.Denied = true
		}
	case kindidentity.DatabaseBindingSignLease:
		lease, err := s.signLease(ctx, *request.SignLease, request.WriterSessionID)
		if err == nil {
			result.Lease, until = &lease, lease.Lease.ValidUntil
		} else {
			result.Denied = true
		}
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || !now.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	result.MeasuredAt, result.ValidUntil = now, until.UTC()
	body, err := result.ProofBody()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	result.Proof = ed25519.Sign(s.grant, body)
	return result, nil
}
