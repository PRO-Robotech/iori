// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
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
func (s *Store) CaptureRetired(ctx context.Context, query RetiredQuery, snapshotID, controllerID string) (RetiredSnapshot, error) {
	if !query.Valid() || !idPattern.MatchString(snapshotID) || !idPattern.MatchString(controllerID) {
		return RetiredSnapshot{}, ErrInvalid
	}
	return transact(ctx, s, query.Scope, func(tx pgx.Tx, key routeKey) (RetiredSnapshot, error) {
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return RetiredSnapshot{}, err
		}
		if !state.Open || state.Fence != (Fence{Generation: query.Generation, Revision: query.Revision,
			TargetsDigest: query.TargetsDigest, ControllerID: controllerID}) ||
			state.removedAtRevision == nil || *state.removedAtRevision != query.RemovedAtRevision {
			return RetiredSnapshot{}, ErrStale
		}
		const lookup = "SELECT snapshot FROM ONLY iori_route.retired_snapshots WHERE scope_key = $1 AND snapshot_id = $2"
		var snapshot RetiredSnapshot
		err = tx.QueryRow(ctx, lookup, key.id, snapshotID).Scan(&snapshot)
		if err == nil {
			if !snapshot.valid() || snapshot.SnapshotID != snapshotID {
				return RetiredSnapshot{}, ErrUnavailable
			}
			if snapshot.Query != query {
				return RetiredSnapshot{}, ErrConflict
			}
			return snapshot, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return RetiredSnapshot{}, err
		}

		destinations, err := readDestinations(ctx, tx, key, state.pool)
		if err != nil {
			return RetiredSnapshot{}, err
		}
		snapshot = RetiredSnapshot{Query: query, SnapshotID: snapshotID, EdgeVersion: state.EdgeVersion, Destinations: destinations}
		if err := tx.QueryRow(ctx, "SELECT pg_catalog.clock_timestamp()").Scan(&snapshot.MeasuredAt); err != nil {
			return RetiredSnapshot{}, err
		}
		snapshot.MeasuredAt = snapshot.MeasuredAt.UTC()
		if !snapshot.valid() {
			return RetiredSnapshot{}, ErrUnavailable
		}
		const insert = "INSERT INTO iori_route.retired_snapshots (scope_key, snapshot_id, snapshot) VALUES ($1, $2, $3)"
		_, err = tx.Exec(ctx, insert, key.id, snapshotID, snapshot)
		return snapshot, err
	})
}

// ReadRetired confirms one bounded batch of historical lookups against WAL.
// Absent selectors and selectors referring to another episode return nil.
// A malformed stored snapshot closes the entire batch.
func (s *Store) ReadRetired(ctx context.Context, lookups []RetiredLookup) ([]*RetiredSnapshot, error) {
	if len(lookups) == 0 || len(lookups) > maxRetiredLookups {
		return nil, ErrInvalid
	}
	scope := lookups[0].Query.Scope
	ids := make([]string, len(lookups))
	for i, lookup := range lookups {
		if lookup.Query.Scope != scope || !lookup.Query.Valid() || !idPattern.MatchString(lookup.SnapshotID) {
			return nil, ErrInvalid
		}
		ids[i] = lookup.SnapshotID
	}
	return transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) ([]*RetiredSnapshot, error) {
		const query = "SELECT snapshot_id, snapshot FROM ONLY iori_route.retired_snapshots WHERE scope_key = $1 AND snapshot_id = ANY($2)"
		rows, err := tx.Query(ctx, query, key.id, ids)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		stored := make(map[string]*RetiredSnapshot, len(lookups))
		for rows.Next() {
			var id string
			var snapshot RetiredSnapshot
			if err := rows.Scan(&id, &snapshot); err != nil {
				return nil, err
			}
			if !snapshot.valid() || snapshot.SnapshotID != id || snapshot.Query.Scope != scope {
				return nil, ErrUnavailable
			}
			stored[id] = &snapshot
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		results := make([]*RetiredSnapshot, len(lookups))
		for i, lookup := range lookups {
			if snapshot := stored[lookup.SnapshotID]; snapshot != nil && snapshot.Query == lookup.Query {
				results[i] = snapshot
			}
		}
		return results, nil
	})
}
