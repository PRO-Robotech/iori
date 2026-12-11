// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRouteAdmitFlushesWALPrefixPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	probe := &routeWALPrefixProbe{admin: admin}
	config.ConnConfig.Tracer = probe
	ledger := openRouteLedgerForTest(t, config, probe)

	var sampleAllowed, markerAllowed bool
	err := ledger.pool.QueryRow(t.Context(), `SELECT
		pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_current_wal_flush_lsn()', 'EXECUTE'),
		pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_logical_emit_message(boolean,text,bytea,boolean)', 'EXECUTE')`).
		Scan(&sampleAllowed, &markerAllowed)
	if err != nil || !sampleAllowed || !markerAllowed {
		t.Fatalf("route runtime local WAL permissions: sample=%t marker=%t: %v", sampleAllowed, markerAllowed, err)
	}

	scope := routeLedgerTestScope("prefix")
	fence := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	backend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	activateRouteLedgerForTest(t, ledger, scope, fence)
	version := routeLedgerSwitchForTest(t, ledger, scope, fence, "pool", []Backend{backend})

	probe.arm()
	claim, admitErr := ledger.Admit(t.Context(), scope, "prefix-dispatch")
	if errors.Is(admitErr, ErrUnavailable) && claim == (Claim{}) {
		assertUnconfirmedDispatch(t, admin, "prefix-dispatch")
	}
	probe.check(t, "admit", admitErr)
	expected := Claim{Scope: scope, Fence: fence, EdgeVersion: version, RequestID: "prefix-dispatch", Backend: backend}
	if admitErr != nil || claim != expected {
		t.Fatalf("checked local prefix did not grant the exact confirmed dispatch: %+v, %v", claim, admitErr)
	}

	probe.arm()
	startedAt := time.Date(2026, 12, 5, 13, 0, 0, 123456000, time.UTC)
	outcome := HTTPOutcome{
		StartedAt: startedAt, CompletedAt: startedAt.Add(time.Second),
		Status: 200, SandboxID: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64),
	}
	err = ledger.CompleteHTTP(t.Context(), scope, claim, outcome)
	probe.check(t, "complete HTTP", err)
	if err != nil {
		t.Fatalf("complete HTTP witness after confirming its original boundary: %v", err)
	}
	probe.inserted = ""
	if recorded, err := ledger.LookupHTTP(t.Context(), scope, claim.RequestID); err != nil || recorded.Claim != claim || recorded.Outcome != outcome {
		t.Fatalf("confirmed response witness differs: %+v, %v", recorded, err)
	}

	probe.arm()
	probe.denyConfirm.Store(true)
	denied, err := ledger.Admit(t.Context(), scope, "prefix-confirm-denied")
	probe.check(t, "confirm denied", err)
	if !errors.Is(err, ErrUnavailable) || denied != (Claim{}) {
		t.Fatalf("local flush granted dispatch without independent confirmation: %+v, %v", denied, err)
	}
	assertUnconfirmedDispatch(t, admin, "prefix-confirm-denied")
}

func assertUnconfirmedDispatch(t *testing.T, admin *pgxpool.Pool, id string) {
	t.Helper()
	var completed bool
	err := admin.QueryRow(t.Context(), "SELECT completed FROM ONLY iori_route.requests WHERE request_id = $1",
		id).Scan(&completed)
	if err != nil || completed {
		t.Fatalf("uncertain admission should remain reserved on the primary: completed=%t, %v", completed, err)
	}
	t.Log("admission with an unconfirmed WAL boundary left the primary row reserved and returned no dispatch")
}

type routeWALPrefixProbe struct {
	routeLedgerTestWAL
	admin             *pgxpool.Pool
	injectAfterCommit atomic.Bool
	injectErr         error
	inserted          string
	wasUnflushed      bool
	sampledFlush      bool
	confirmed         string
	commitBackend     uint32
	sampleBackend     uint32
	flushBackend      uint32
}

func (p *routeWALPrefixProbe) arm() {
	p.injectErr = nil
	p.inserted, p.confirmed = "", ""
	p.wasUnflushed, p.sampledFlush = false, false
	p.commitBackend, p.sampleBackend, p.flushBackend = 0, 0, 0
	p.injectAfterCommit.Store(true)
}

func (p *routeWALPrefixProbe) check(t *testing.T, operation string, err error) {
	t.Helper()
	if p.injectErr != nil {
		t.Fatalf("insert independent WAL tail: %v", p.injectErr)
	}
	sameBackend := p.flushBackend != 0 && p.commitBackend == p.sampleBackend && p.sampleBackend == p.flushBackend
	t.Logf("%s: captured boundary %s was unflushed=%t, confirmed boundary %s, same-backend flush=%t",
		operation, p.inserted, p.wasUnflushed, p.confirmed, sameBackend)
	if p.inserted == "" || !p.sampledFlush || p.confirmed == "" {
		t.Fatalf("%s skipped captured-prefix sampling or independent confirmation: %v", operation, err)
	}
	if p.flushBackend != 0 && !sameBackend {
		t.Fatalf("%s used different sessions for commit, sampling and local flush", operation)
	}
}

func (p *routeWALPrefixProbe) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if p.confirmed != "" || p.inserted == "" {
		return ctx
	}
	if strings.Contains(data.SQL, "pg_catalog.pg_current_wal_insert_lsn()") {
		p.sampledFlush = strings.Contains(data.SQL, "pg_catalog.pg_current_wal_flush_lsn()")
		p.sampleBackend = conn.PgConn().PID()
	}
	if strings.Contains(data.SQL, "'iori.wal_confirm'") {
		p.flushBackend = conn.PgConn().PID()
	}
	return ctx
}

func (p *routeWALPrefixProbe) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil || data.CommandTag.String() != "COMMIT" || !p.injectAfterCommit.CompareAndSwap(true, false) {
		return
	}
	p.commitBackend = conn.PgConn().PID()
	// Append WAL from another SQL session after COMMIT and before
	// the route transaction samples the global insert position.
	p.injectErr = p.admin.QueryRow(ctx, `WITH pending AS MATERIALIZED (
		SELECT pg_catalog.pg_logical_emit_message(false, 'iori.route.fixture', ''::bytea, false) AS lsn
	) SELECT lsn::text, pg_catalog.pg_current_wal_flush_lsn() < lsn FROM pending`).
		Scan(&p.inserted, &p.wasUnflushed)
}

func (p *routeWALPrefixProbe) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if p.injectErr != nil {
		return p.injectErr
	}
	if p.inserted != "" {
		p.confirmed = boundary.InsertLSN
		var covers, locallyFlushed bool
		err := p.admin.QueryRow(ctx, `SELECT $1::text::pg_lsn >= $2::text::pg_lsn,
			pg_catalog.pg_current_wal_flush_lsn() >= $1::text::pg_lsn`, boundary.InsertLSN, p.inserted).
			Scan(&covers, &locallyFlushed)
		if err != nil {
			return err
		}
		if !covers || !locallyFlushed {
			return errors.New("the confirmation boundary does not cover flushed concurrent WAL")
		}
	}
	return p.routeLedgerTestWAL.Confirm(ctx, approval, boundary)
}
