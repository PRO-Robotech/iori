// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

var errAttemptStore = errors.New("Vault operation attempt ledger unavailable")

// AttemptStore is the protected Vault route's shared ledger. Store success is a
// precondition for forwarding the operation. All replicas use the same ledger
// for an installation, so replacing a route, profile or signing key cannot
// make an already consumed attempt available.
type AttemptStore struct {
	pool         *pgxpool.Pool
	wal          store.WALAuthority
	installation string
}

// OpenAttemptStore connects to the ledger's approved primary with the
// restricted runtime role. The operator installs the ledger separately.
func OpenAttemptStore(ctx context.Context, configuration *pgxpool.Config, wal store.WALAuthority, installation string, contract store.DatabaseContract) (*AttemptStore, error) {
	if configuration == nil || configuration.ConnConfig == nil || !jwsv1.ValidID(installation) {
		return nil, errAttemptStore
	}
	if (contract != store.ContractVaultRoute && contract != store.ContractVaultWorkloadGuard) || configuration.ConnConfig.User != contract.Login() {
		return nil, errAttemptStore
	}
	scoped, err := store.RequireDatabaseContract(wal, contract)
	if err != nil {
		return nil, errAttemptStore
	}
	config := configuration.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return errAttemptStore
		}
		if validateConnect != nil {
			return validateConnect(ctx, conn)
		}
		return nil
	}
	afterConnect := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if afterConnect != nil {
			if err := afterConnect(ctx, conn); err != nil {
				return err
			}
		}
		if store.AuthenticateJournalSession(ctx, conn, contract) != nil {
			return errAttemptStore
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errAttemptStore
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errAttemptStore
	}
	return &AttemptStore{pool: pool, wal: scoped, installation: installation}, nil
}

func (s *AttemptStore) Close() { s.pool.Close() }

// Consume accepts exactly one use of a verified attempt while its deadline is
// live. A caller must require true and nil error before dispatch. A lost or
// unconfirmed commit never authorizes dispatch.
func (s *AttemptStore) Consume(ctx context.Context, attemptID string, expiresAt time.Time) (bool, error) {
	now := time.Now()
	if !jwsv1.ValidJTI(attemptID) || !expiresAt.After(now) || expiresAt.After(now.Add(maxWindow)) || ctx.Err() != nil {
		return false, nil
	}
	ctx, stop := context.WithDeadline(ctx, expiresAt)
	defer stop()
	var consumed bool
	err := store.WithWAL(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, `SELECT iori_vault_route.consume_attempt($1, $2::text::uuid, $3)`,
			s.installation, attemptID, expiresAt.UTC()).Scan(&consumed)
		return consumed, err
	})
	if err != nil {
		return false, errAttemptStore
	}
	return consumed && ctx.Err() == nil && time.Now().Before(expiresAt), nil
}
