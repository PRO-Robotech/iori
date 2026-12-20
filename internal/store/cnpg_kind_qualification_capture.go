// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrCNPGKindQualificationConflict = errors.New("CNPG Kind qualification capture did not match its live request")

type CNPGKindQualificationCaptureRecord struct {
	Nonce     string
	ExpiresAt time.Time
	Request   []byte
	Claim     string
	Capture   []byte
}

func (s *Store) ReadCNPGKindQualificationCapture(ctx context.Context, epoch, nonce string) ([]CNPGKindQualificationCaptureRecord, error) {
	var result []CNPGKindQualificationCaptureRecord
	err := WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		const query = `SELECT nonce::text, expires_at, request, capture
			FROM iori.read_cnpg_kind_qualification_capture($1::uuid, NULLIF($2, '')::uuid)`
		rows, err := tx.Query(ctx, query, epoch, nonce)
		if err != nil {
			return false, err
		}
		result, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (CNPGKindQualificationCaptureRecord, error) {
			var fact CNPGKindQualificationCaptureRecord
			err := r.Scan(&fact.Nonce, &fact.ExpiresAt, &fact.Request, &fact.Capture)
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

func (s *Store) AdvanceCNPGKindQualificationCapture(ctx context.Context, epoch string, record CNPGKindQualificationCaptureRecord) error {
	return WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var accepted bool
		const query = `SELECT iori.advance_cnpg_kind_qualification_capture($1::uuid, $2::uuid, $3, $4, NULLIF($5, '')::uuid, $6)`
		if err := tx.QueryRow(ctx, query, epoch, record.Nonce, record.ExpiresAt, record.Request, record.Claim, record.Capture).Scan(&accepted); err != nil {
			return false, err
		}
		if !accepted {
			return false, ErrCNPGKindQualificationConflict
		}
		return true, nil
	})
}
