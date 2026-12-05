// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

const FenceMechanism = "fenced_at_owner"

// MeasureClosed is available to a current successor while its Iori assignment
// is pending. The exact closed epoch must have no unresolved Job effects.
func (o *Owner) MeasureClosed(ctx context.Context, gate Gate) (ClosedFence, error) {
	if !o.validGate(gate, false) {
		return ClosedFence{}, ErrInvalid
	}
	if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
		return ClosedFence{}, err
	}
	checkpoint, err := o.journal.ReadClosedFence(ctx, gate)
	if err != nil {
		return ClosedFence{}, err
	}
	if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
		return ClosedFence{}, err
	}
	return checkpoint, nil
}

// AttestClosed uses a signer installed for this owner's jobs target. The
// installation keeps previously fenced Kubernetes names and namespaces
// protected throughout the interval recorded by the journal.
func (o *Owner) AttestClosed(ctx context.Context, gate Gate, observedAt time.Time, signer *fenceproof.Signer) (fenceproof.Proof, error) {
	if signer == nil {
		return fenceproof.Proof{}, ErrUnavailable
	}
	checkpoint, err := o.MeasureClosed(ctx, gate)
	if err != nil {
		return fenceproof.Proof{}, err
	}
	if !checkpoint.Covers(gate, observedAt) {
		return fenceproof.Proof{}, ErrStale
	}
	attempt := fenceproof.Attempt{
		Address: fenceproof.Address(gate.Scope.Address), Generation: gate.Pair.Generation, Revision: gate.Pair.Revision,
		TargetsDigest: gate.Pair.TargetsDigest, RequestedAt: checkpoint.ReadyAt, ObservedAt: observedAt,
		Kind: "jobs", TargetID: gate.Scope.TargetID, Mechanism: FenceMechanism, EvidenceRef: checkpoint.EvidenceRef,
	}
	proof, err := signer.Sign(time.Now(), attempt)
	if err != nil {
		return fenceproof.Proof{}, ErrUnavailable
	}
	return fenceproof.Proof{
		Target:    store.FenceTarget{Kind: attempt.Kind, TargetID: attempt.TargetID},
		Mechanism: attempt.Mechanism, EvidenceRef: attempt.EvidenceRef, Attestation: proof,
	}, nil
}

// ReadClosedFence fixes the first ready observation of this closed epoch under
// the same lock as the gate transitions. A later call extends only MeasuredAt.
func (s *Postgres) ReadClosedFence(ctx context.Context, gate Gate) (ClosedFence, error) {
	if !gate.valid() || gate.Open {
		return ClosedFence{}, ErrInvalid
	}
	var checkpoint ClosedFence
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, gate.Scope); err != nil {
			return err
		}
		current, err := readPostgresGate(ctx, tx, gate.Scope)
		if err != nil {
			return err
		}
		if current == nil || *current != gate {
			return ErrStale
		}
		const pendingQuery = `SELECT EXISTS (
			SELECT FROM iori_job_ledger.runs WHERE ` + scopedRunPredicate + ` AND state IN ('reserved', 'created'))`
		var pending bool
		if err := tx.QueryRow(ctx, pendingQuery, postgresScopeArgs(gate.Scope)...).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return ErrDenied
		}
		const closedEpoch = gateEpochPredicate + ` AND NOT is_open`
		args := postgresGateEpochArgs(gate)
		const mark = `UPDATE iori_job_ledger.gates SET fence_ready_at = clock_timestamp()
			WHERE ` + closedEpoch + ` AND fence_ready_at IS NULL`
		if _, err := tx.Exec(ctx, mark, args...); err != nil {
			return err
		}
		const measure = `SELECT fence_ready_at, date_trunc('milliseconds', clock_timestamp())
			FROM iori_job_ledger.gates WHERE ` + closedEpoch
		return tx.QueryRow(ctx, measure, args...).Scan(&checkpoint.ReadyAt, &checkpoint.MeasuredAt)
	})
	if err != nil {
		return ClosedFence{}, err
	}
	checkpoint.Gate = gate
	checkpoint.ReadyAt, checkpoint.MeasuredAt = checkpoint.ReadyAt.UTC(), checkpoint.MeasuredAt.UTC()
	identity, err := json.Marshal(struct {
		Gate    Gate
		ReadyAt time.Time
	}{gate, checkpoint.ReadyAt})
	if err != nil {
		return ClosedFence{}, ErrUnavailable
	}
	checkpoint.EvidenceRef = "fence-" + hashBytes(append([]byte("iori/job/closed-fence/v1\x00"), identity...))
	return checkpoint, nil
}
