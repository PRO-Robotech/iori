// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// The worker lives and drains with the active scoped writer. Its cadence
// serves short read and activation permits during longer CNPG reconciliation.
func (s *activeDatabaseWriterSessions) reconcilePublicationDirectory(ctx context.Context, scope dborderowner.Scope) {
	var workers sync.WaitGroup
	if s.publicationReader != nil {
		workers.Go(func() { s.reconcilePublicationReads(ctx, scope) })
	}
	if s.activation != nil {
		workers.Go(func() {
			for ctx.Err() == nil {
				_ = s.reconcilePublicationActivation(ctx, scope)
				timer := time.NewTimer(250 * time.Millisecond)
				select {
				case <-ctx.Done():
				case <-timer.C:
				}
				timer.Stop()
			}
		})
	}
	workers.Wait()
}

func (s *activeDatabaseWriterSessions) reconcilePublicationReads(ctx context.Context, scope dborderowner.Scope) {
	entry, err := s.lookup(ctx, scope)
	if err != nil {
		return
	}
	for ctx.Err() == nil {
		err := s.reconcilePublicationRead(ctx, scope)
		delay := 250 * time.Millisecond
		// A waiting binding operation may need several independent provider
		// confirmations within its original three-second deadline.
		if entry.bindingWaits.Load() > 0 && err == nil {
			delay = 25 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-entry.bindingWake:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (s *activeDatabaseWriterSessions) reconcilePublicationActivation(ctx context.Context, scope dborderowner.Scope) error {
	entry, err := s.lookup(ctx, scope)
	if err != nil {
		return err
	}
	if entry.activate == nil || s.activationClient == nil {
		return dborderowner.ErrUnavailable
	}
	var complete kindidentity.DatabasePublicationActivationComplete
	receipt, err := readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (*kindidentity.BaoDatabasePublicationReceipt, error) {
		pull, report, err := s.activationClient(read)
		if err != nil {
			return nil, err
		}
		complete = report
		return pull(read, scope, entry.publicationID)
	})
	if err != nil || receipt == nil {
		return err
	}
	if complete == nil || receipt.Key.Scope != scope || receipt.Assignment.WriterSessionID != entry.publicationID || !receipt.ValidActivation(time.Now()) {
		return dborderowner.ErrDenied
	}
	return s.activatePublication(ctx, *receipt, func(live context.Context) error {
		return complete(live, *receipt)
	})
}
