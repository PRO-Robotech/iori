// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

type requestPoolKey struct{}
type requestPool uint8

const (
	heavyQueryPool requestPool = iota + 1
	controllerReportPool
)

// WithHeavyQuery selects the pool for a recognized, expensive public method.
func WithHeavyQuery(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestPoolKey{}, heavyQueryPool)
}

// WithControllerReport selects the reserved pool for a private status or barrier report.
func WithControllerReport(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestPoolKey{}, controllerReportPool)
}

// NewWithRequestPools separates connections while keeping the same authoritative
// PostgreSQL data and WAL policy for the entire Store.
func NewWithRequestPools(ordinary, heavy, reports *pgxpool.Pool, authority WALAuthority) (*Store, error) {
	if ordinary == nil || heavy == nil || reports == nil || authority == nil ||
		ordinary == heavy || ordinary == reports || heavy == reports {
		return nil, errors.New("store requires distinct ordinary, heavy query, and controller report pools and a WAL authority")
	}
	return &Store{pool: ordinary, heavy: heavy, reports: reports, authority: authority}, nil
}

func (s *Store) requestPool(ctx context.Context) *pgxpool.Pool {
	switch ctx.Value(requestPoolKey{}) {
	case heavyQueryPool:
		return s.heavy
	case controllerReportPool:
		return s.reports
	default:
		return s.pool
	}
}
