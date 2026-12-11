// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/routeprobe"
)

var ErrHTTPOutcomeMissing = errors.New("HTTP completion was not recorded on the verified ledger")

var containerdIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HTTPOutcome is a complete response observed by the trusted route relay.
// The ledger records both timestamps in UTC at microsecond precision.
type HTTPOutcome struct {
	StartedAt, CompletedAt time.Time
	Status                 int
	SandboxID, ContainerID string
	ProbeNonce             string `json:",omitempty"`
	ProbePath              string `json:",omitempty"`
}

type RecordedHTTP struct {
	Claim   Claim
	Outcome HTTPOutcome
}

// CompleteHTTP records the witnessed response and settles the exact claim in
// the same transaction. A confirmed replay must carry the same witness.
func (s *Store) CompleteHTTP(ctx context.Context, scope Scope, claim Claim, outcome HTTPOutcome) error {
	outcome, valid := canonicalHTTPOutcome(outcome)
	if !valid {
		return ErrInvalid
	}
	return s.complete(ctx, scope, claim, &outcome)
}

// LookupHTTP reads a remotely confirmed witness or confirms its absence.
func (s *Store) LookupHTTP(ctx context.Context, scope Scope, requestID string) (RecordedHTTP, error) {
	if !idPattern.MatchString(requestID) {
		return RecordedHTTP{}, ErrInvalid
	}
	result, err := transact(ctx, s, scope, func(tx pgx.Tx, key routeKey) (RecordedHTTP, error) {
		if _, err := lockRoute(ctx, tx, key); err != nil {
			return RecordedHTTP{}, err
		}
		const query = `SELECT dispatch, completed, http_outcome FROM ONLY iori_route.requests
			WHERE scope_key = $1 AND request_id = $2`
		var claim Claim
		var completed bool
		var outcome *HTTPOutcome
		err := tx.QueryRow(ctx, query, key.id, requestID).Scan(&claim, &completed, &outcome)
		if errors.Is(err, pgx.ErrNoRows) {
			return RecordedHTTP{}, nil
		}
		if err != nil || !claim.valid(scope) || claim.RequestID != requestID {
			return RecordedHTTP{}, ErrUnavailable
		}
		if outcome == nil {
			return RecordedHTTP{}, nil
		}
		canonical, valid := canonicalHTTPOutcome(*outcome)
		if !completed || !valid || canonical != *outcome {
			return RecordedHTTP{}, ErrUnavailable
		}
		return RecordedHTTP{Claim: claim, Outcome: canonical}, nil
	})
	if err == nil && result.Claim.RequestID == "" {
		return RecordedHTTP{}, ErrHTTPOutcomeMissing
	}
	return result, err
}

func canonicalHTTPOutcome(outcome HTTPOutcome) (HTTPOutcome, bool) {
	startedAt := outcome.StartedAt.UTC()
	completedAt := outcome.CompletedAt.UTC()
	if completedAt.Before(startedAt) ||
		outcome.Status < 200 || outcome.Status > 599 ||
		((outcome.ProbeNonce != "" || outcome.ProbePath != "") &&
			(!routeprobe.ValidNonce(outcome.ProbeNonce) || !routeprobe.ValidPath(outcome.ProbePath))) ||
		!containerdIDPattern.MatchString(outcome.SandboxID) || !containerdIDPattern.MatchString(outcome.ContainerID) {
		return HTTPOutcome{}, false
	}
	outcome.StartedAt = startedAt.Truncate(time.Microsecond)
	outcome.CompletedAt = completedAt.Truncate(time.Microsecond)
	if outcome.StartedAt.IsZero() || outcome.StartedAt.Year() < 1 || outcome.CompletedAt.Year() > 9999 {
		return HTTPOutcome{}, false
	}
	return outcome, true
}
