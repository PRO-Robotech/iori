// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrCNPGKindWriterFenceConflict = errors.New("CNPG Kind writer fence did not confirm the enrolled snapshot")

// ConfirmCNPGKindWriterFence fixes one exact protection snapshot for the Kind
// installation. All API replicas recover the latest bounded, WAL-confirmed
// interval. Renewal adds an overlapping interval for the enrolled snapshot.
func (s *Store) ConfirmCNPGKindWriterFence(ctx context.Context, installation string, fingerprint [sha256.Size]byte) (
	id string, activeSince, validUntil time.Time, err error,
) {
	err = WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, `SELECT fence_id::text, active_since, valid_until
			FROM iori.confirm_cnpg_kind_writer_fence($1, $2)`, installation, fingerprint[:]).Scan(&id, &activeSince, &validUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrCNPGKindWriterFenceConflict
		}
		return err == nil, err
	})
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	return id, activeSince.UTC(), validUntil.UTC(), nil
}
