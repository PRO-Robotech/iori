// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ReadOpenActivation returns the accepted bundle bound to the exact WAL-visible
// open gate. An ordinary v1 opening has an empty activation bundle.
func (s *Postgres) ReadOpenActivation(ctx context.Context, gate Gate) (string, error) {
	if !gate.valid() || !gate.Open {
		return "", ErrInvalid
	}
	var activation string
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		current, err := readPostgresGateRecord(ctx, tx, gate.Scope)
		if err != nil {
			return err
		}
		if current == nil || current.Gate != gate {
			return ErrStale
		}
		activation = current.permit.Admission.ActivationBundleDigest
		return nil
	})
	return activation, err
}

// ReadSlot resolves the exact physical name reserved for either contender.
// The same WAL authority confirms both a matching entry and its absence.
func (s *Postgres) ReadSlot(ctx context.Context, slot Slot) (*Entry, error) {
	if !slot.valid() {
		return nil, ErrInvalid
	}
	var result *Entry
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		const query = `SELECT ` + entryColumns + ` FROM iori_job_ledger.runs
			WHERE cluster_id = $1 AND namespace_uid = $2 AND object_name = $3`
		entry, err := scanPostgresEntry(tx.QueryRow(ctx, query, slot.ClusterID, slot.NamespaceUID, slot.Name))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.Ticket.Slot != slot {
			return ErrDenied
		}
		result = &entry
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
