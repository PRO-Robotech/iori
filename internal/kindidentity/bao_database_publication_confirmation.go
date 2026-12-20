// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// NewBaoDatabasePublicationConfirmationClient observes a publication through
// a fresh request to the central Iori directory, under the caller's deadline.
func NewBaoDatabasePublicationConfirmationClient(scope dborderowner.Scope, transport ownerhttp.Config,
) (func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error), error) {
	if !dborderbridge.ValidNativePublicationScope(scope) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newDatabaseEnrollmentDirectoryClient(transport, dborderbridge.NativePublicationConfirmationPath, DatabasePublicationReadLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
		var none BaoDatabaseDataPKIConfirmation
		if key.Scope != scope {
			return none, dborderowner.ErrDenied
		}
		started := time.Now()
		result, err := awaitDatabasePublicationRead(ctx, client, timeout, DatabasePublicationReadRequest{Kind: "publication", Key: key})
		if err != nil || result.Publication == nil {
			return none, dborderowner.ErrUnavailable
		}
		fact := result.Publication
		return ConfirmObservedBaoDatabasePublication(key, fact.WriterSessionID, fact.Observation, started)
	}, nil
}

// ConfirmObservedBaoDatabasePublication binds the D5/D6 callback to an
// already authenticated observation from the active installation writer.
func ConfirmObservedBaoDatabasePublication(key dborderowner.Key, writerSessionID string,
	fact dborderbridge.NativePublicationObservation, started time.Time,
) (BaoDatabaseDataPKIConfirmation, error) {
	if !jwsv1.ValidJTI(writerSessionID) || !fact.ValidFor(key, started, time.Now()) {
		return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
	}
	if _, err := BuildBaoDatabaseDataCertificate(fact.Publication); err != nil {
		return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
	}
	fact.Publication.PublishedAt = fact.Publication.PublishedAt.UTC()
	return BaoDatabaseDataPKIConfirmation{
		Publication: fact.Publication, DecisionID: fact.DecisionID, ServerSPKISHA256: fact.ServerSPKISHA256,
		Assignment: DatabaseEnrollmentConfirmation{
			Scope: fact.Publication.Key.Scope, EnrollmentGeneration: fact.Publication.Enrollment.Generation,
			AssignmentID: fact.AssignmentID, AssignmentGeneration: fact.AssignmentGeneration, AssignmentRevision: fact.AssignmentRevision,
			WorkloadServiceAccountID: fact.WorkloadServiceAccountID, WorkloadClientID: fact.WorkloadClientID,
			WriterSessionID: writerSessionID, WALGeneration: fact.WALGeneration, ObservedAt: fact.ObservedAt, ValidUntil: fact.ValidUntil,
		},
	}, nil
}
