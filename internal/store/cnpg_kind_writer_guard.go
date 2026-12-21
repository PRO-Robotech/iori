// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrCNPGKindWriterGuardConflict = errors.New("CNPG Kind writer guard state conflict")

type CNPGKindWriterGuardState struct {
	Requested bool

	// ExchangeID identifies the latest exchange, including when it already issued the lease.
	ExchangeID    string
	ExchangeUntil time.Time
	Challenge     []byte
	Claimed       bool
	Receipts      []byte

	LeaseExchangeID string
	Lease           []byte
	WitnessUntil    time.Time
}

func (s *Store) ReadCNPGKindWriterGuard(ctx context.Context, epoch string) (CNPGKindWriterGuardState, error) {
	var state CNPGKindWriterGuardState
	err := WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var exchange, leaseExchange *string
		var exchangeUntil, witnessUntil *time.Time
		const query = `SELECT requested, exchange_id::text, exchange_until, challenge, claimed, receipts, lease_exchange_id::text, lease, witness_until
			FROM iori.read_cnpg_kind_writer_guard('iori-mvp', $1::uuid)`
		err := tx.QueryRow(ctx, query, epoch).Scan(&state.Requested, &exchange, &exchangeUntil, &state.Challenge,
			&state.Claimed, &state.Receipts, &leaseExchange, &state.Lease, &witnessUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if exchange != nil {
			state.ExchangeID, state.ExchangeUntil = *exchange, exchangeUntil.UTC()
		}
		if leaseExchange != nil {
			state.LeaseExchangeID = *leaseExchange
		}
		if witnessUntil != nil {
			state.WitnessUntil = witnessUntil.UTC()
		}
		return true, nil
	})
	if err != nil {
		return CNPGKindWriterGuardState{}, err
	}
	return state, nil
}

func (s *Store) AdvanceCNPGKindWriterGuard(ctx context.Context, epoch, action, nonce, claim string, deadline time.Time, body []byte) error {
	var until *time.Time
	if !deadline.IsZero() {
		value := deadline.UTC().Truncate(time.Microsecond)
		until = &value
	}
	return WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var accepted bool
		const query = `SELECT iori.advance_cnpg_kind_writer_guard(
			'iori-mvp', $1::uuid, $2, NULLIF($3, '')::uuid, NULLIF($4, '')::uuid, $5, $6)`
		if err := tx.QueryRow(ctx, query, epoch, action, nonce, claim, until, body).Scan(&accepted); err != nil {
			return false, err
		}
		if !accepted {
			return false, ErrCNPGKindWriterGuardConflict
		}
		return true, nil
	})
}
