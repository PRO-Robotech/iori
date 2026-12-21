// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RuntimeAuthority uses a separate publication for the isolated report login.
// The pool, rather than any caller-controlled field, selects that identity.
func RuntimeAuthority(authority WALAuthority, reports *pgxpool.Pool) (WALAuthority, error) {
	source, ok := authority.(databaseContractSource)
	if !ok || source == nil {
		return nil, ErrWALAuthorityUnavailable
	}
	return databaseContractAuthority{source: source, contract: ContractAPIRuntime, reports: reports}, nil
}

type runtimeTransactionKey struct{}

type databaseGrantReader interface {
	ReadDatabaseGrant(context.Context, WALBoundary) (time.Time, error)
}

// OpenRuntimePool only sets up connections. The migration history, membership
// graph and privileges are exclusively observed by the WAL controller. The
// diagnostic pool consumes a single publication in CheckReadiness.
func OpenRuntimePool(ctx context.Context, config *pgxpool.Config, authority WALAuthority, contract DatabaseContract, probe bool) (*pgxpool.Pool, error) {
	if config == nil || config.ConnConfig == nil || config.ConnConfig.User == "" || config.ConnConfig.Database == "" ||
		contract != ContractAPIRuntime && contract != ContractAPIReport {
		return nil, errors.New("PostgreSQL runtime requires an enrolled database and login")
	}
	source, ok := authority.(databaseContractSource)
	if !ok || source == nil {
		return nil, ErrWALAuthorityUnavailable
	}
	config = config.Copy()
	login, database := config.ConnConfig.User, config.ConnConfig.Database
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return err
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
		return authenticateRuntimeSession(ctx, conn, login, database)
	}
	if !probe {
		scoped := databaseContractAuthority{source: source, contract: contract}
		prepare, before := config.PrepareConn, config.BeforeAcquire
		config.BeforeAcquire = nil
		config.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
			if prepare != nil {
				if use, err := prepare(ctx, conn); !use || err != nil {
					return use, err
				}
			} else if before != nil && !before(ctx, conn) {
				return false, nil
			}
			// The transaction will bind the actual session when it opens
			// its WAL approval. Never consume a separate approval here.
			purpose, _ := ctx.Value(runtimeTransactionKey{}).(DatabaseContract)
			if purpose == contract || (contract == ContractAPIRuntime && purpose == ContractCLILogin) {
				return true, nil
			}
			// Direct reads and worker queries also need the controller's
			// current grant, including on already-open connections.
			session, err := sampleBoundSession(ctx, conn, false, contract)
			if err != nil {
				return false, err
			}
			// A missing publication is not a transport failure. Keep the
			// connection ready for recovery without forcing a reconnect.
			return true, scoped.readGrant(ctx, session)
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.New("could not create the PostgreSQL runtime pool")
	}
	return pool, nil
}

func (scoped databaseContractAuthority) readGrant(ctx context.Context, session databaseSession) error {
	bound, err := scoped.bind(session)
	if err != nil {
		return err
	}
	reader, ok := bound.(databaseGrantReader)
	if !ok {
		return ErrWALAuthorityUnavailable
	}
	if stamp, err := reader.ReadDatabaseGrant(ctx, session.WALBoundary); err != nil || stamp.IsZero() {
		return ErrWALAuthorityUnavailable
	}
	return nil
}

func authenticateRuntimeSession(ctx context.Context, conn QueryRower, login, database string) error {
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT current_user = session_user AND session_user = $1
        AND pg_catalog.current_database() = $2`, login, database).Scan(&ok); err != nil || !ok {
		return ErrWALSampleIneligible
	}
	return nil
}
