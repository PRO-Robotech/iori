// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testpostgres

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TraceAdmission observes actual SQL until the caller finishes opening a pool.
// The later WAL operation must still check durability on its own connection.
func TraceAdmission(t testing.TB, config *pgxpool.Config) func() {
	t.Helper()
	if config.ConnConfig.Tracer != nil {
		t.Fatal("unexpected existing admission tracer")
	}
	trace := new(admissionTrace)
	config.ConnConfig.Tracer = trace
	return func() {
		t.Helper()
		trace.done.Store(true)
		if !trace.observed.Load() {
			t.Error("the pool did not authenticate its SQL session")
		}
		if trace.server.Load() {
			t.Error("a product pool inspected server durability settings during startup")
		}
	}
}

type admissionTrace struct {
	done, observed, server atomic.Bool
}

func (a *admissionTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !a.done.Load() {
		sql := strings.ToLower(data.SQL)
		if strings.Contains(sql, "session_user") && strings.Contains(sql, "current_user") {
			a.observed.Store(true)
		}
		for _, setting := range []string{"fsync", "full_page_writes", "synchronous_standby_names", "wal_level"} {
			if strings.Contains(sql, setting) {
				a.server.Store(true)
			}
		}
	}
	return ctx
}

func (*admissionTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
