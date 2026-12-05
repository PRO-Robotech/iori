// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const maxRuntimeConnections = 12

type runtimePools struct {
	ordinary *pgxpool.Pool
	heavy    *pgxpool.Pool
	reports  *pgxpool.Pool
	probes   *pgxpool.Pool
}

type runtimePool struct {
	name string
	pool **pgxpool.Pool
}

func (p *runtimePools) entries() [4]runtimePool {
	return [4]runtimePool{
		{"ordinary", &p.ordinary}, {"heavy", &p.heavy},
		{"reports", &p.reports}, {"probes", &p.probes},
	}
}

func openRuntimePools(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (_ *runtimePools, err error) {
	total := min(config.MaxConns, maxRuntimeConnections)
	if total < 4 {
		return nil, errors.New("PostgreSQL runtime requires at least four connections for ordinary, heavy, report and probe pools")
	}
	// Reserve one diagnostic connection even when all request pools are full.
	reserved := (total - 1) / 3
	limits := [4]int32{total - 1 - 2*reserved, reserved, reserved, 1}
	pools := new(runtimePools)
	defer func() {
		if err != nil {
			pools.close()
		}
	}()
	for i, entry := range pools.entries() {
		lane := config.Copy()
		lane.MaxConns = limits[i]
		lane.MinConns = min(config.MinConns, total) * lane.MaxConns / total
		lane.MinIdleConns = min(config.MinIdleConns, total) * lane.MaxConns / total
		*entry.pool, err = store.OpenRuntimePool(ctx, lane)
		if err != nil {
			return nil, fmt.Errorf("open PostgreSQL %s pool: %w", entry.name, err)
		}
		repo, err := store.New(*entry.pool, wal)
		if err != nil {
			return nil, fmt.Errorf("configure PostgreSQL %s pool: %w", entry.name, err)
		}
		if err := repo.CheckSchema(ctx); err != nil {
			return nil, fmt.Errorf("verify PostgreSQL startup schema: %w (%s pool)", err, entry.name)
		}
	}
	return pools, nil
}

func (p *runtimePools) close() {
	for _, entry := range p.entries() {
		if *entry.pool != nil {
			(*entry.pool).Close()
		}
	}
}
