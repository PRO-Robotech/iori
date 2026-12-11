// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/store"
)

const activeIntervalLimit = 15 * time.Second

type ActiveQuery struct {
	Scope                Scope
	Generation, Revision int64
	TargetsDigest        string
	ComponentID          string
}

func (q ActiveQuery) Valid() bool {
	return q.Scope.Valid() && q.Generation > 0 && q.Revision > 0 &&
		digestPattern.MatchString(q.TargetsDigest) && idPattern.MatchString(q.ComponentID)
}

type ActiveLookup struct {
	Query      ActiveQuery
	SnapshotID string
}

type ActiveDestination struct {
	Destination
	Instance RouteInstance
}

type ActiveSnapshot struct {
	Query                 ActiveQuery
	SnapshotID, Endpoint  string
	EdgeVersion           int64
	MeasuredAt, ValidFrom time.Time
	Destinations          []ActiveDestination
	Probe                 RecordedHTTP
}

func (s ActiveSnapshot) valid() bool {
	claim, outcome := s.Probe.Claim, s.Probe.Outcome
	canonical, valid := canonicalHTTPOutcome(outcome)
	if !s.Query.Valid() || !idPattern.MatchString(s.SnapshotID) || s.Endpoint == "" || s.EdgeVersion < 1 ||
		s.ValidFrom.Unix() <= 0 || s.MeasuredAt.Before(s.ValidFrom) || s.MeasuredAt.Sub(s.ValidFrom) > activeIntervalLimit ||
		len(s.Destinations) == 0 || len(s.Destinations) > maxDestinations || !claim.valid(s.Query.Scope) ||
		claim.EdgeVersion != s.EdgeVersion || claim.Fence.Generation != s.Query.Generation ||
		claim.Fence.Revision != s.Query.Revision || claim.Fence.TargetsDigest != s.Query.TargetsDigest ||
		!valid || outcome != canonical || outcome.Status >= 300 || outcome.ProbeNonce == "" ||
		outcome.StartedAt.Before(s.ValidFrom) || outcome.CompletedAt.After(s.MeasuredAt) {
		return false
	}
	found := false
	uids := make(map[string]bool, len(s.Destinations))
	for i, dest := range s.Destinations {
		if dest.Backend != dest.Instance.Backend || !dest.Instance.valid() || dest.InFlight < 0 ||
			(!dest.Accepting && dest.InFlight == 0) || dest.Instance.Generation > s.Query.Generation ||
			dest.Instance.Revision > s.Query.Revision || uids[dest.Backend.PodUID] ||
			(i > 0 && compareBackends(s.Destinations[i-1].Backend, dest.Backend) >= 0) {
			return false
		}
		uids[dest.Backend.PodUID] = true
		found = found || (dest.Accepting && dest.Backend == claim.Backend)
	}
	return found
}

// ActiveProbe makes one ordinary GET at the configured HTTPS endpoint. The
// result contains the route edge's receipt ID, and the status of that response.
type ActiveProbe interface {
	Probe(context.Context, string) (string, int, error)
}

type activeStart struct {
	EdgeVersion int64
	ValidFrom   time.Time
	Snapshot    *ActiveSnapshot
}

// CaptureActive observes an open route across a real TLS exchange. The SQL
// start samples the route under lock before the probe, and the final capture
// matches its outcome and full set of destinations under the same route lock.
func (s *ActiveStore) CaptureActive(ctx context.Context, query ActiveQuery, id, controller string) (ActiveSnapshot, error) {
	if !s.allowedQuery(query) || !idPattern.MatchString(id) || !idPattern.MatchString(controller) {
		return ActiveSnapshot{}, ErrInvalid
	}
	if s.capture == nil || controller != s.controllerID {
		return ActiveSnapshot{}, ErrStale
	}
	var start activeStart
	var approval store.WALApproval
	var approvalDigest string
	err := store.WithWALApproval(ctx, s.capture, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, wal store.WALApproval) (bool, error) {
		const begin = `SELECT iori_route.begin_active($1::text, $2::jsonb, $3::bigint, $4::bigint, $5::text,
			$6::text, $7::text, $8::text, $9::text, $10::text)`
		digest, _, err := hashedJSON("iori/route-probe-wal-approval/v1", wal)
		if err != nil {
			return false, ErrUnavailable
		}
		var payload []byte
		if err := tx.QueryRow(ctx, begin, s.key.id, s.key.scope, query.Generation, query.Revision, query.TargetsDigest,
			query.ComponentID, id, controller, s.endpoint, digest).Scan(&payload); err != nil {
			return false, err
		}
		if payload == nil {
			return false, ErrStale
		}
		if json.Unmarshal(payload, &start) != nil || start.EdgeVersion <= 0 || start.ValidFrom.Unix() <= 0 {
			return false, ErrUnavailable
		}
		approval, approvalDigest = wal, digest
		return true, nil
	})
	if err != nil {
		return ActiveSnapshot{}, activeError(err)
	}
	if start.Snapshot != nil {
		return s.validateCapture(*start.Snapshot, query, id, controller)
	}
	probeCtx, cancel := context.WithDeadline(ctx, start.ValidFrom.Add(activeIntervalLimit))
	defer cancel()
	nonce, err := uuid.NewRandom()
	if err != nil {
		return ActiveSnapshot{}, ErrUnavailable
	}
	requestID, status, err := s.probe.Probe(probeCtx, nonce.String())
	if err != nil || !idPattern.MatchString(requestID) || status < 200 || status > 299 {
		return ActiveSnapshot{}, ErrUnavailable
	}
	var result ActiveSnapshot
	err = store.WithWALApproval(probeCtx, s.capture, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx, wal store.WALApproval) (bool, error) {
		if wal != approval {
			return false, ErrStale
		}
		const capture = `SELECT iori_route.capture_active($1::text, $2::jsonb, $3::bigint, $4::bigint, $5::text,
			$6::text, $7::text, $8::text, $9::text, $10::bigint, $11::timestamptz, $12::text, $13::integer, $14::text,
			$15::text, $16::text)`
		var payload []byte
		if err := tx.QueryRow(probeCtx, capture, s.key.id, s.key.scope, query.Generation, query.Revision, query.TargetsDigest,
			query.ComponentID, id, controller, s.endpoint, start.EdgeVersion, start.ValidFrom, requestID, status, approvalDigest,
			nonce.String(), s.probePath).Scan(&payload); err != nil {
			return false, err
		}
		if payload == nil {
			return false, ErrStale
		}
		if json.Unmarshal(payload, &result) != nil {
			return false, ErrUnavailable
		}
		_, err := s.validateCapture(result, query, id, controller)
		return err == nil, err
	})
	if err != nil {
		return ActiveSnapshot{}, activeError(err)
	}
	return result, nil
}

func (s *ActiveStore) validateCapture(result ActiveSnapshot, query ActiveQuery, id, controller string) (ActiveSnapshot, error) {
	if !result.valid() || result.Query != query || result.Endpoint != s.endpoint || result.SnapshotID != id ||
		result.Probe.Outcome.ProbePath != s.probePath ||
		result.Probe.Claim.Fence.ControllerID != controller {
		return ActiveSnapshot{}, ErrUnavailable
	}
	return result, nil
}

func activeError(err error) error {
	switch {
	case errors.Is(err, ErrStale):
		return ErrStale
	default:
		var sqlError *pgconn.PgError
		if errors.As(err, &sqlError) && sqlError.Code == "23505" {
			return ErrConflict
		}
		return ErrUnavailable
	}
}

func (s *ActiveStore) allowedQuery(query ActiveQuery) bool {
	return query.Valid() && query.Scope == s.scope && query.ComponentID == s.componentID
}

// ReadActive confirms a batch of immutable snapshots using a separate
// reader role. Missing and out-of-pair selectors have nil entries.
func (s *ActiveStore) ReadActive(ctx context.Context, lookups []ActiveLookup) ([]*ActiveSnapshot, error) {
	if len(lookups) == 0 || len(lookups) > maxRetiredLookups {
		return nil, ErrInvalid
	}
	ids := make([]string, len(lookups))
	for i, lookup := range lookups {
		if !s.allowedQuery(lookup.Query) || !idPattern.MatchString(lookup.SnapshotID) {
			return nil, ErrInvalid
		}
		ids[i] = lookup.SnapshotID
	}
	stored := make(map[string]*ActiveSnapshot, len(ids))
	err := store.WithWAL(ctx, s.reader, s.wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, `SELECT snapshot_id, snapshot FROM iori_route.read_active($1::text, $2::jsonb, $3::text[])`,
			s.key.id, s.key.scope, ids)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var snapshot ActiveSnapshot
			if err := rows.Scan(&id, &snapshot); err != nil {
				return false, err
			}
			if !snapshot.valid() || !s.allowedQuery(snapshot.Query) || snapshot.Endpoint != s.endpoint ||
				snapshot.Probe.Outcome.ProbePath != s.probePath ||
				snapshot.SnapshotID != id || stored[id] != nil {
				return false, ErrUnavailable
			}
			stored[id] = &snapshot
		}
		return true, rows.Err()
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	results := make([]*ActiveSnapshot, len(lookups))
	for i, lookup := range lookups {
		if saved := stored[lookup.SnapshotID]; saved != nil && saved.Query == lookup.Query {
			results[i] = saved
		}
	}
	return results, nil
}
