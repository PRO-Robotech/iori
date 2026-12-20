// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrCNPGKindCreateAuditConflict = errors.New("CNPG Kind CREATE audit observation does not match the live selector")

type CNPGKindCreateAuditRecord struct {
	Challenge   string
	ExpiresAt   time.Time
	Selector    []byte
	Observation []byte
}

func (s *Store) ReadCNPGKindCreateAudit(ctx context.Context, epoch, challenge string) ([]CNPGKindCreateAuditRecord, error) {
	var result []CNPGKindCreateAuditRecord
	err := WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		const query = `SELECT challenge::text, expires_at, selector, observation
			FROM iori.read_cnpg_kind_create_audit($1::uuid, NULLIF($2, '')::uuid)`
		rows, err := tx.Query(ctx, query, epoch, challenge)
		if err != nil {
			return false, err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CNPGKindCreateAuditRecord, error) {
			var fact CNPGKindCreateAuditRecord
			err := row.Scan(&fact.Challenge, &fact.ExpiresAt, &fact.Selector, &fact.Observation)
			fact.ExpiresAt = fact.ExpiresAt.UTC()
			return fact, err
		})
		return err == nil, err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) AdvanceCNPGKindCreateAudit(ctx context.Context, epoch string, fact CNPGKindCreateAuditRecord) error {
	return WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var accepted bool
		const query = `SELECT iori.advance_cnpg_kind_create_audit($1::uuid, $2::uuid, $3, $4, $5)`
		if err := tx.QueryRow(ctx, query, epoch, fact.Challenge, fact.ExpiresAt, fact.Selector, fact.Observation).Scan(&accepted); err != nil {
			return false, err
		}
		if !accepted {
			return false, ErrCNPGKindCreateAuditConflict
		}
		return true, nil
	})
}
