// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// The worker lives and drains with the active scoped writer. A dedicated
// cadence lets a short activation permit reach that writer even during a
// separate CNPG reconciliation that is waiting for its audit window.
func (s *activeDatabaseWriterSessions) reconcilePublicationActivations(ctx context.Context, scope dborderowner.Scope) {
	for ctx.Err() == nil {
		_ = s.reconcilePublicationActivation(ctx, scope)
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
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
