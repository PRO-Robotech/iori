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
	ordinary     *pgxpool.Pool
	heavy        *pgxpool.Pool
	reports      *pgxpool.Pool
	probes       *pgxpool.Pool
	reportProbes *pgxpool.Pool
}

type runtimePool struct {
	name string
	pool **pgxpool.Pool
}

func (p *runtimePools) entries() []runtimePool {
	entries := []runtimePool{
		{"ordinary", &p.ordinary}, {"heavy", &p.heavy},
		{"reports", &p.reports}, {"probes", &p.probes},
	}
	if p.reportProbes != nil {
		entries = append(entries, runtimePool{"report_probes", &p.reportProbes})
	}
	return entries
}

func openRuntimePools(ctx context.Context, config *pgxpool.Config, transition *TrustedBuildTransitionConfig, wal store.WALAuthority) (_ *runtimePools, err error) {
	if config == nil || config.ConnConfig == nil {
		return nil, errors.New("PostgreSQL runtime requires a database profile")
	}
	total := min(config.MaxConns, maxRuntimeConnections)
	pools := new(runtimePools)
	entries := pools.entries()
	// Reserve a diagnostic slot for each independent login without
	// competing for the connections used by handlers and workers.
	if transition != nil {
		entries = append(entries, runtimePool{"report_probes", &pools.reportProbes})
	}
	if total < int32(len(entries)) {
		return nil, fmt.Errorf("PostgreSQL runtime requires at least %d connections for the configured pools", len(entries))
	}
	available := total - int32(len(entries)-3)
	reserved := available / 3
	limits := [5]int32{available - 2*reserved, reserved, reserved, 1, 1}
	defer func() {
		if err != nil {
			pools.close()
		}
	}()
	for i, entry := range entries {
		profile := config
		verifier := transition != nil && (entry.pool == &pools.reports || entry.pool == &pools.reportProbes)
		contract := store.ContractAPIRuntime
		if verifier {
			profile = transition.ReportDatabase
			if profile == nil || profile.ConnConfig == nil || profile.ConnConfig.User == config.ConnConfig.User ||
				profile.ConnConfig.Database != config.ConnConfig.Database {
				return nil, errors.New("trusted-build reports require an independent login on the API database")
			}
			contract = store.ContractAPIReport
		}
		lane := profile.Copy()
		lane.MaxConns = limits[i]
		lane.MinConns = min(config.MinConns, total) * lane.MaxConns / total
		lane.MinIdleConns = min(config.MinIdleConns, total) * lane.MaxConns / total
		*entry.pool, err = store.OpenRuntimePool(ctx, lane, wal, contract, entry.pool == &pools.probes || entry.pool == &pools.reportProbes)
		if err != nil {
			return nil, fmt.Errorf("open PostgreSQL %s pool: %w", entry.name, err)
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
