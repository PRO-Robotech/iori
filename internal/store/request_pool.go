// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

type requestClassKey struct{}

// RequestClass selects local connection budgets for a serving request.
type RequestClass uint8

const (
	heavyQueryRequest RequestClass = iota + 1
	ControllerReportRequest
	ReadinessProbeRequest
)

// WithHeavyQuery selects the pool for a recognized, expensive public method.
func WithHeavyQuery(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestClassKey{}, heavyQueryRequest)
}

// WithControllerReport selects the reserved pool for a private status or barrier report.
func WithControllerReport(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestClassKey{}, ControllerReportRequest)
}

// WithReadinessProbe selects the reserved WAL transport for serving probes.
func WithReadinessProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestClassKey{}, ReadinessProbeRequest)
}

// RequestClassFromContext reads the server-selected connection budget.
func RequestClassFromContext(ctx context.Context) RequestClass {
	class, _ := ctx.Value(requestClassKey{}).(RequestClass)
	return class
}

// NewWithRequestPools separates connections while keeping the same authoritative
// PostgreSQL data and WAL policy for the entire Store.
func NewWithRequestPools(ordinary, heavy, reports *pgxpool.Pool, authority WALAuthority) (*Store, error) {
	if ordinary == nil || heavy == nil || reports == nil || authority == nil ||
		ordinary == heavy || ordinary == reports || heavy == reports {
		return nil, errors.New("store requires distinct ordinary, heavy query, and controller report pools and a WAL authority")
	}
	return &Store{pool: ordinary, heavy: heavy, reports: reports, authority: authority,
		catalogSlots: make(chan struct{}, min(heavy.Stat().MaxConns(), maxConcurrentCatalogSnapshots))}, nil
}

func (s *Store) requestPool(ctx context.Context) *pgxpool.Pool {
	switch RequestClassFromContext(ctx) {
	case heavyQueryRequest:
		return s.heavy
	case ControllerReportRequest:
		return s.reports
	default:
		return s.pool
	}
}
