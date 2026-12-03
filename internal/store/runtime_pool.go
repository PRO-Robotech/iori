// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OpenRuntimePool checks the server role and login before accepting a new
// connection. A replacement connection after failover passes the same checks.
func OpenRuntimePool(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error) {
	if config == nil {
		return nil, errors.New("PostgreSQL runtime requires a pool configuration")
	}
	config = config.Copy()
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
		return checkRuntime(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.New("could not create the PostgreSQL runtime pool")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errors.New("could not admit the PostgreSQL runtime login")
	}
	return pool, nil
}
