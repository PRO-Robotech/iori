// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ JobOutcomeJournal = (*Postgres)(nil)

const outcomeColumns = `job_uid, state, runtime_image_digest, execution_evidence_ref, outcome_ref,
	completed_at, completed_at_submicrosecond, bindings, fence_dispatch_closed`
const insertOutcome = `INSERT INTO iori_job_ledger.outcomes (` + runKeyColumns + `, ` + outcomeColumns + `)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`

// RecordOutcome appends terminal evidence after it has been independently
// proved by the owner. The current epoch, original ticket and bound real Job
// UID must all agree. A confirmed replay returns the original evidence.
func (s *Postgres) RecordOutcome(ctx context.Context, gate Gate, ticket Ticket, jobUID string, outcome TerminalOutcome) (OutcomeRecord, error) {
	if !gate.valid() || !ticket.valid() || gate.Scope != ticket.Scope || !referencePattern.MatchString(jobUID) {
		return OutcomeRecord{}, ErrInvalid
	}
	outcome, err := outcome.Canonical()
	if err != nil {
		return OutcomeRecord{}, err
	}
	sameOpenEpoch := gate.Open && gate.Pair == ticket.Pair && gate.ControllerID == ticket.ControllerID
	if !sameOpenEpoch && !gate.Pair.advances(ticket.Pair) {
		return OutcomeRecord{}, ErrStale
	}
	var result OutcomeRecord
	err = s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, gate.Scope); err != nil {
			return err
		}
		const currentGate = `SELECT 1 FROM iori_job_ledger.gates WHERE ` + gateEpochPredicate + `
			AND is_open = $12 FOR SHARE`
		var one int
		err := tx.QueryRow(ctx, currentGate, append(postgresGateEpochArgs(gate), gate.Open)...).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStale
		}
		if err != nil {
			return err
		}
		entry, err := readPostgresEntry(ctx, tx, ticket.Key, true)
		if err != nil {
			return err
		}
		if entry == nil || entry.Ticket != ticket || entry.State != Created || entry.Object.UID != jobUID {
			return ErrConflict
		}
		prior, err := readPostgresOutcome(ctx, tx, *entry)
		if err != nil {
			return err
		}
		if prior != nil {
			if !prior.Outcome.equal(outcome) {
				return ErrConflict
			}
			result = *prior
			return nil
		}
		if entry.FenceClaimed && !outcome.FenceDispatchClosed {
			return ErrDenied
		}
		microseconds := outcome.CompletedAt.Truncate(time.Microsecond)
		remainder := int16(outcome.CompletedAt.Sub(microseconds))
		_, err = tx.Exec(ctx, insertOutcome, append(postgresRunKeyArgs(ticket.Key), jobUID, string(outcome.State),
			outcome.RuntimeImageDigest, outcome.ExecutionEvidenceRef, outcome.OutcomeRef, microseconds, remainder,
			outcome.Bindings, outcome.FenceDispatchClosed)...)
		if err != nil {
			return err
		}
		result = OutcomeRecord{Ticket: ticket, JobUID: jobUID, Outcome: outcome}
		return nil
	})
	if err != nil {
		return OutcomeRecord{}, err
	}
	return result, nil
}

// ReadOutcome reads the exact logical run's terminal evidence independently of
// current gate, generation and Kubernetes availability.
func (s *Postgres) ReadOutcome(ctx context.Context, key Key) (*OutcomeRecord, error) {
	if !key.valid() {
		return nil, ErrInvalid
	}
	var result *OutcomeRecord
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		entry, err := readPostgresEntry(ctx, tx, key, false)
		if err != nil || entry == nil {
			return err
		}
		result, err = readPostgresOutcome(ctx, tx, *entry)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func readPostgresOutcome(ctx context.Context, tx pgx.Tx, entry Entry) (*OutcomeRecord, error) {
	const query = `SELECT ` + outcomeColumns + ` FROM iori_job_ledger.outcomes WHERE ` + runKeyPredicate
	record := OutcomeRecord{Ticket: entry.Ticket}
	outcome := &record.Outcome
	var remainder int16
	err := tx.QueryRow(ctx, query, postgresRunKeyArgs(entry.Ticket.Key)...).Scan(&record.JobUID, &outcome.State,
		&outcome.RuntimeImageDigest, &outcome.ExecutionEvidenceRef, &outcome.OutcomeRef, &outcome.CompletedAt,
		&remainder, &outcome.Bindings, &outcome.FenceDispatchClosed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if entry.State != Created || entry.Object.UID != record.JobUID || remainder < 0 || remainder > 999 ||
		(entry.FenceClaimed && !outcome.FenceDispatchClosed) {
		return nil, ErrUnavailable
	}
	outcome.CompletedAt = outcome.CompletedAt.UTC().Add(time.Duration(remainder))
	canonical, err := outcome.Canonical()
	if err != nil || !canonical.equal(*outcome) {
		return nil, ErrUnavailable
	}
	return &record, nil
}
