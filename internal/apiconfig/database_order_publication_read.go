// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func (s *activeDatabaseWriterSessions) reconcilePublicationRead(ctx context.Context, scope dborderowner.Scope) error {
	entry, err := s.lookup(ctx, scope)
	if err != nil {
		return err
	}
	if entry.readPublication == nil || s.publicationReader == nil {
		return dborderowner.ErrUnavailable
	}
	var finish kindidentity.DatabasePublicationReadCompletion
	claim, err := readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (*kindidentity.DatabasePublicationReadClaim, error) {
		pull, complete, err := s.publicationReader(read)
		if err != nil {
			return nil, err
		}
		finish = complete
		return pull(read, scope, entry.publicationID)
	})
	if err != nil || claim == nil {
		return err
	}
	if finish == nil || claim.Request.Key.Scope != scope || !claim.Valid(time.Now()) {
		return dborderowner.ErrDenied
	}
	ctx, stop := context.WithDeadline(ctx, claim.Assignment.ValidUntil)
	defer stop()
	_, err = readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (struct{}, error) {
		result := s.observePublicationRead(read, entry, *claim)
		if read.Err() != nil || !entry.active() || !time.Now().Before(claim.Assignment.ValidUntil) {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		return struct{}{}, finish(read, claim.Request, result)
	})
	return err
}

func (s *activeDatabaseWriterSessions) observePublicationRead(ctx context.Context, entry *activeDatabaseWriterSession,
	claim kindidentity.DatabasePublicationReadClaim,
) kindidentity.DatabasePublicationReadResult {
	q := claim.Request
	result := kindidentity.DatabasePublicationReadResult{WriterSessionID: entry.publicationID}
	if q.Migration != nil {
		if entry.migration.order == nil {
			return result
		}
		fact, err := entry.migration.order(ctx, q.Migration.Subject, q.MigrationOrder(), q.Migration.RegisteredVersion)
		if ctx.Err() != nil {
			return result
		}
		assignment := claim.Assignment
		switch {
		case errors.Is(err, dborderowner.ErrDenied), errors.Is(err, dborderowner.ErrNotFound):
			assignment.ObservedAt = time.Now().UTC()
			result.Migration = &kindidentity.DatabaseMigrationReadObservation{Denied: true, Assignment: assignment}
		case err == nil:
			if assignment.ValidUntil.Before(fact.FreshUntil) {
				fact.FreshUntil = assignment.ValidUntil
			}
			assignment.ObservedAt, assignment.ValidUntil = fact.ObservedAt, fact.FreshUntil
			result.Migration = &kindidentity.DatabaseMigrationReadObservation{Fact: &fact, Assignment: assignment}
		}
		if _, ok := result.Confirmation(q, time.Now()); !ok {
			result.Migration = nil
		}
		return result
	}
	if q.Kind != "publication" && entry.readInitial != nil && s.enrollments != nil && s.enrollments.reports != nil {
		fact, err := s.readInitialBinding(ctx, entry, q.Initial(), q.StartedAt)
		if err == nil {
			result.Initial = &fact
		}
	}
	if result.Initial == nil && q.Kind != "initial" && ctx.Err() == nil {
		fact, err := entry.readPublication(ctx, q.Key)
		if err == nil {
			if deadline, _ := ctx.Deadline(); deadline.Before(fact.ValidUntil) {
				fact.ValidUntil = deadline.UTC()
			}
			fact.Publication.PublishedAt = fact.Publication.PublishedAt.UTC()
			result.Publication = &dborderbridge.NativePublicationConfirmationResponse{Request: q.Publication(),
				WriterSessionID: entry.publicationID, Observation: fact}
		}
	}
	observed, valid := result.Confirmation(q, time.Now())
	current := claim.Assignment
	observed.ObservedAt, observed.ValidUntil = current.ObservedAt, current.ValidUntil
	if !valid || ((result.Initial != nil || result.Publication != nil) && observed != current) {
		return kindidentity.DatabasePublicationReadResult{WriterSessionID: entry.publicationID}
	}
	return result
}
