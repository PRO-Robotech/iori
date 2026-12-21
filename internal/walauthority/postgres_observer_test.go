// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestObserveCLILoginDatabaseOID(t *testing.T) {
	const databaseOID uint32 = 16390
	for _, tc := range []struct {
		name string
		oid  uint32
		err  error
		want uint32
	}{
		{name: "valid grants", oid: databaseOID, want: databaseOID},
		{name: "missing schema", err: pgx.ErrNoRows},
		{name: "query failure after scanning OID", oid: databaseOID, err: errors.New("catalog query failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			query := catalogQueryFunc(func(ctx context.Context, _ string, _ ...any) pgx.Row {
				calls++
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > cliLoginObservationTimeout {
					t.Fatal("catalog query must have a bounded deadline")
				}
				return catalogScanFunc(func(dest ...any) error {
					*dest[0].(*uint32) = tc.oid
					return tc.err
				})
			})
			if got := observeCLILoginDatabaseOID(t.Context(), query); got != tc.want || calls != 1 {
				t.Fatalf("catalog returned %d, want %d, after %d queries", got, tc.want, calls)
			}
		})
	}

	t.Run("too little time before publication deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), cliLoginObservationTimeout)
		defer cancel()
		query := catalogQueryFunc(func(context.Context, string, ...any) pgx.Row {
			t.Fatal("catalog query consumed the remaining readiness budget")
			return nil
		})
		if got := observeCLILoginDatabaseOID(ctx, query); got != 0 {
			t.Fatalf("catalog returned %d without a query", got)
		}
	})
}

type catalogQueryFunc func(context.Context, string, ...any) pgx.Row

func (f catalogQueryFunc) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return f(ctx, sql, args...)
}

type catalogScanFunc func(...any) error

func (f catalogScanFunc) Scan(dest ...any) error {
	return f(dest...)
}
