// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/store"
)

const maxRetiredLookups = 256

// RetiredQuery identifies the exact episode and report coordinates. Controller
// identity is checked during capture and is not needed to read a saved fact.
type RetiredQuery struct {
	Scope                                   Scope
	Generation, Revision, RemovedAtRevision int64
	TargetsDigest                           string
}

func (q RetiredQuery) Valid() bool {
	return q.Scope.Valid() && q.Generation > 0 && q.RemovedAtRevision >= 2 &&
		q.RemovedAtRevision <= q.Revision && digestPattern.MatchString(q.TargetsDigest)
}

type RetiredLookup struct {
	Query      RetiredQuery
	SnapshotID string
}

// RetiredSnapshot is one point measurement, including all old in-flight
// requests. No observation interval or instance readiness is asserted.
type RetiredSnapshot struct {
	Query        RetiredQuery
	SnapshotID   string
	EdgeVersion  int64
	MeasuredAt   time.Time
	Destinations []Destination
}

func (s RetiredSnapshot) valid() bool {
	if !s.Query.Valid() || !idPattern.MatchString(s.SnapshotID) || s.EdgeVersion < 1 ||
		s.MeasuredAt.Unix() <= 0 || s.Destinations == nil || len(s.Destinations) > maxDestinations {
		return false
	}
	for i, destination := range s.Destinations {
		if !validBackend(destination.Backend) || destination.Accepting || destination.InFlight < 1 ||
			(i > 0 && compareBackends(s.Destinations[i-1].Backend, destination.Backend) >= 0) {
			return false
		}
	}
	return true
}

// CaptureRetired records the complete retired pool and outstanding requests
// under the same lock as publication, assignment and traffic admission. An
// exact retry returns the original measurement while the caller still owns
// the same fence and retirement episode.
func (s *RetiredStore) CaptureRetired(ctx context.Context, query RetiredQuery, snapshotID, controllerID string) (RetiredSnapshot, error) {
	if query.Scope != s.scope || !query.Valid() || !idPattern.MatchString(snapshotID) || !idPattern.MatchString(controllerID) {
		return RetiredSnapshot{}, ErrInvalid
	}
	if s.capture == nil || controllerID != s.controllerID {
		return RetiredSnapshot{}, ErrStale
	}
	var snapshot RetiredSnapshot
	err := store.WithWAL(ctx, s.capture, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const capture = `SELECT iori_route.capture_retired($1::text, $2::jsonb, $3::bigint, $4::bigint, $5::bigint, $6::text, $7::text, $8::text)`
		var payload []byte
		if err := tx.QueryRow(ctx, capture, s.key.id, s.key.scope, query.Generation, query.Revision, query.RemovedAtRevision,
			query.TargetsDigest, snapshotID, controllerID).Scan(&payload); err != nil {
			var databaseError *pgconn.PgError
			if errors.As(err, &databaseError) && databaseError.Code == "23505" {
				return false, ErrConflict
			}
			return false, err
		}
		if payload == nil {
			return false, ErrStale
		}
		if json.Unmarshal(payload, &snapshot) != nil || !snapshot.valid() || snapshot.SnapshotID != snapshotID || snapshot.Query.Scope != s.scope {
			return false, ErrUnavailable
		}
		if snapshot.Query != query {
			return false, ErrConflict
		}
		return true, nil
	})
	switch err {
	case nil:
		return snapshot, nil
	case ErrStale, ErrConflict:
		return RetiredSnapshot{}, err
	default:
		return RetiredSnapshot{}, ErrUnavailable
	}
}

// ReadRetired confirms one bounded batch of historical lookups against WAL.
// Absent selectors and selectors referring to another episode return nil.
// A malformed stored snapshot closes the entire batch.
func (s *RetiredStore) ReadRetired(ctx context.Context, lookups []RetiredLookup) ([]*RetiredSnapshot, error) {
	if len(lookups) == 0 || len(lookups) > maxRetiredLookups {
		return nil, ErrInvalid
	}
	ids := make([]string, len(lookups))
	for i, lookup := range lookups {
		if lookup.Query.Scope != s.scope || !lookup.Query.Valid() || !idPattern.MatchString(lookup.SnapshotID) {
			return nil, ErrInvalid
		}
		ids[i] = lookup.SnapshotID
	}
	stored := make(map[string]*RetiredSnapshot, len(lookups))
	err := store.WithWAL(ctx, s.reader, s.wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		const query = "SELECT snapshot_id, snapshot FROM iori_route.read_retired($1::text, $2::jsonb, $3::text[])"
		rows, err := tx.Query(ctx, query, s.key.id, s.key.scope, ids)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var snapshot RetiredSnapshot
			if err := rows.Scan(&id, &snapshot); err != nil {
				return false, err
			}
			if !snapshot.valid() || snapshot.SnapshotID != id || snapshot.Query.Scope != s.scope || stored[id] != nil {
				return false, ErrUnavailable
			}
			stored[id] = &snapshot
		}
		return true, rows.Err()
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	results := make([]*RetiredSnapshot, len(lookups))
	for i, lookup := range lookups {
		if snapshot := stored[lookup.SnapshotID]; snapshot != nil && snapshot.Query == lookup.Query {
			results[i] = snapshot
		}
	}
	return results, nil
}
