// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
)

// databaseStatus borrows the current writer. Withdrawal cancels an in-flight
// SQL probe and waits for it to release the credentials before replacement.
func (s *activeDatabaseWriterSessions) databaseStatus(ctx context.Context, basis dborderstatus.Basis) (dborderstatus.Observation, error) {
	var none dborderstatus.Observation
	started := time.Now()
	scope := dborderowner.Scope{InstallationID: basis.InstallationID, Address: basis.Address}
	entry, err := s.lookup(ctx, scope)
	if err != nil {
		return none, err
	}
	if entry.readStatus == nil {
		return none, dborderowner.ErrUnavailable
	}
	return readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (dborderstatus.Observation, error) {
		fact, err := entry.readStatus(read, basis)
		if err != nil {
			return none, err
		}
		now := time.Now()
		if fact.Basis != basis || fact.ObservedAt.Before(started) || !dborderstatus.FreshWindow(fact.ObservedAt, now, fact.FreshUntil) {
			return none, dborderowner.ErrUnavailable
		}
		switch fact.Reason {
		case dborderstatus.WaitingForResources, dborderstatus.WaitingForBinding, dborderstatus.ProvisioningFailed, dborderstatus.PostgreSQLReady, dborderstatus.WaitingForPostgreSQL:
		default:
			return none, dborderowner.ErrDenied
		}
		if fact.SQLReachable != (fact.Reason == dborderstatus.PostgreSQLReady) {
			return none, dborderowner.ErrDenied
		}
		if deadline, ok := read.Deadline(); ok && deadline.Before(fact.FreshUntil) {
			fact.FreshUntil = deadline.UTC()
		}
		if !now.Before(fact.FreshUntil) {
			return none, dborderowner.ErrUnavailable
		}
		return fact, nil
	})
}
