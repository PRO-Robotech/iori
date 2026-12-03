// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OpenRuntimePool checks the runtime role before the pool can use a new
// connection. A replacement connection after failover must pass the same check.
func OpenRuntimePool(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error) {
	if config == nil {
		return nil, errors.New("PostgreSQL runtime requires a pool configuration")
	}
	config = config.Copy()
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
