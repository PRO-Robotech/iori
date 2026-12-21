// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

func TestPostgresJobLedger(t *testing.T) {
	ctx := t.Context()
	config, admin := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	checkConfig := testpostgres.TraceAdmission(t, config)
	first, second := openPostgresJobLedger(t, config, wal), openPostgresJobLedger(t, config, wal)
	checkConfig()

	t.Run("WAL-confirmed absence and one reservation across pools", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("race")
		if got, err := first.ReadGate(ctx, gate.Scope); got != nil || err != nil {
			t.Fatalf("absent gate: %+v %v", got, err)
		}
		if got, err := first.Read(ctx, ticket.Key); got != nil || err != nil || wal.confirmed.Load() != 2 {
			t.Fatalf("absent entry: %+v %v (confirmed=%d)", got, err, wal.confirmed.Load())
		}
		if _, permit, err := first.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()}); permit || !errors.Is(err, ErrStale) {
			t.Fatalf("reservation with no gate: permit=%t %v", permit, err)
		}
		openPostgresJobGate(t, first, gate)
		if replay, err := second.Close(ctx, gate); err != nil || !replay.Open {
			t.Fatalf("idempotent close over open epoch: %+v %v", replay, err)
		}
		attempts := racePostgresJobPermits(first, second, func(s *Postgres) (bool, error) {
			entry, permit, err := s.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()})
			if err == nil && (entry.Ticket != ticket || entry.State != Reserved) {
				err = fmt.Errorf("unexpected entry: %+v", entry)
			}
			return permit, err
		})
		requireOnePostgresJobPermit(t, attempts)

		changed := ticket
		changed.ImageDigest = postgresJobTestDigest("f")
		if _, permit, err := second.Reserve(ctx, changed, PolicyAdmission{Gate: changed.openGate()}); permit || !errors.Is(err, ErrConflict) {
			t.Fatalf("same key with different immutable image: permit=%t %v", permit, err)
		}
		alias := ticket
		alias.Key.Address.ProjectID = "different-project"
		if got, err := second.Read(ctx, alias.Key); got != nil || !errors.Is(err, ErrConflict) {
			t.Fatalf("noncanonical address reached existing key: %+v %v", got, err)
		}
		aliasGate := gate
		aliasGate.Scope.Address = alias.Key.Address
		if _, err := second.Close(ctx, aliasGate); !errors.Is(err, ErrConflict) {
			t.Fatalf("noncanonical address reached existing gate: %v", err)
		}
		reassignedGate := nextPostgresJobGate(gate)
		reassignedGate.Scope.OwnerID = "different-owner"
		if _, err := second.Close(ctx, reassignedGate); !errors.Is(err, ErrConflict) {
			t.Fatalf("owner change bypassed an unresolved reservation for the same target: %v", err)
		}
		if _, err := second.Open(ctx, reassignedGate, postgresJobTestOpeningPermit(reassignedGate)); !errors.Is(err, ErrConflict) {
			t.Fatalf("different owner opened a gate for an existing target: %v", err)
		}
		if pending, err := second.Pending(ctx, reassignedGate.Scope); pending != nil || !errors.Is(err, ErrConflict) {
			t.Fatalf("aliased owner obtained a pending snapshot: %+v %v", pending, err)
		}
		otherGate := gate
		otherGate.Scope.OwnerID, otherGate.Scope.TargetID = "different-owner", "different-target"
		openPostgresJobGate(t, first, otherGate)
		other := ticket
		other.Scope = otherGate.Scope
		other.Slot.Name = "different-placement"
		if _, permit, err := second.Reserve(ctx, other, PolicyAdmission{Gate: other.openGate()}); permit || !errors.Is(err, ErrConflict) {
			t.Fatalf("placement or owner altered logical uniqueness: permit=%t %v", permit, err)
		}
		other.Key.RunKey, other.Slot = "different-run", ticket.Slot
		if _, permit, err := second.Reserve(ctx, other, PolicyAdmission{Gate: other.openGate()}); permit || !errors.Is(err, ErrConflict) {
			t.Fatalf("logical alias claimed the same physical name: permit=%t %v", permit, err)
		}

		if pending, err := second.Pending(ctx, otherGate.Scope); err != nil || len(pending) != 0 {
			t.Fatalf("other scope read predecessor evidence: %+v %v", pending, err)
		}
		if _, err := first.Resolve(ctx, ticket, Physical{UID: "unsolicited-fence", Kind: PhysicalFence}); !errors.Is(err, ErrConflict) {
			t.Fatalf("unclaimed fence accepted: %v", err)
		}
		claim := Physical{UID: "run-uid", Kind: PhysicalRun}
		entry, err := second.Resolve(ctx, ticket, claim)
		if err != nil || entry.State != Created || entry.Object != claim {
			t.Fatalf("bind real Job: %+v %v", entry, err)
		}
		if replay, err := first.Resolve(ctx, ticket, claim); err != nil || replay != entry {
			t.Fatalf("bound UID replay differs: %+v %v", replay, err)
		}
		if _, err := second.Resolve(ctx, ticket, Physical{UID: "recreated-job", Kind: PhysicalRun}); !errors.Is(err, ErrConflict) {
			t.Fatalf("bound UID altered: %v", err)
		}
		successor := nextPostgresJobGate(gate)
		if closed, err := first.Close(ctx, successor); err != nil || closed.Open {
			t.Fatalf("close successor: %+v %v", closed, err)
		}
		if pending, err := second.Pending(ctx, gate.Scope); err != nil || len(pending) != 1 || pending[0] != entry {
			t.Fatalf("created predecessor disappeared from pending: %+v %v", pending, err)
		}
		if _, err := second.Open(ctx, successor, postgresJobTestOpeningPermit(successor)); !errors.Is(err, ErrDenied) {
			t.Fatalf("successor opened despite created predecessor: %v", err)
		}
	})

	t.Run("physical uniqueness serializes different scope owners", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("physical-race")
		alternateGate, alternate := postgresJobTestTicket("physical-alternate")
		alternateGate.Scope.OwnerID = "alternate-owner"
		alternate.Scope, alternate.Slot = alternateGate.Scope, ticket.Slot
		openPostgresJobGate(t, first, gate)
		openPostgresJobGate(t, second, alternateGate)
		results := racePostgresJobPermits(first, second, func(s *Postgres) (bool, error) {
			if s == first {
				_, permit, err := s.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()})
				return permit, err
			}
			_, permit, err := s.Reserve(ctx, alternate, PolicyAdmission{Gate: alternate.openGate()})
			return permit, err
		})
		winner, loser := results[0], results[1]
		if !winner.allowed {
			winner, loser = loser, winner
		}
		if !winner.allowed || winner.err != nil || loser.allowed || !errors.Is(loser.err, ErrConflict) {
			t.Fatalf("physical name had multiple winners or failed to report the competing scope: %+v", results)
		}
	})

	t.Run("one unresolved dispatch per owner across targets", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("owner-capacity")
		alternateGate := gate
		alternateGate.Scope.TargetID = "alternate-target"
		alternate := ticket
		alternate.Scope = alternateGate.Scope
		alternate.Key.RunKey = "alternate-run"
		alternate.Slot.Name = "job-owner-capacity-alternate"
		openPostgresJobGate(t, first, gate)
		openPostgresJobGate(t, second, alternateGate)

		results := racePostgresJobPermits(first, second, func(s *Postgres) (bool, error) {
			candidate := ticket
			if s == second {
				candidate = alternate
			}
			_, permit, err := s.Reserve(ctx, candidate, PolicyAdmission{Gate: candidate.openGate()})
			return permit, err
		})
		winner, loser := results[0], results[1]
		if !winner.allowed {
			winner, loser = loser, winner
		}
		if !winner.allowed || winner.err != nil || loser.allowed || !errors.Is(loser.err, ErrConflict) {
			t.Fatalf("owner needed exactly one permit across different target keys: %+v", results)
		}

		reserved, waiting := ticket, alternate
		if entry, err := second.Read(ctx, ticket.Key); err != nil {
			t.Fatal(err)
		} else if entry == nil {
			reserved, waiting = alternate, ticket
		}
		if entry, permit, err := second.Reserve(ctx, reserved, PolicyAdmission{Gate: reserved.openGate()}); err != nil || permit || entry.State != Reserved {
			t.Fatalf("exact replay while capacity is occupied: %+v permit=%t %v", entry, permit, err)
		}
		if entry, err := first.Read(ctx, waiting.Key); err != nil || entry != nil {
			t.Fatalf("losing reservation left a row: %+v %v", entry, err)
		}
		otherGate := gate
		otherGate.Scope.OwnerID, otherGate.Scope.TargetID = "another-owner", "another-target"
		other := ticket
		other.Scope, other.Key.RunKey, other.Slot.Name = otherGate.Scope, "another-run", "job-owner-capacity-other"
		openPostgresJobGate(t, first, otherGate)
		if entry, permit, err := first.Reserve(ctx, other, PolicyAdmission{Gate: other.openGate()}); err != nil || !permit || entry.State != Reserved {
			t.Fatalf("reservation consumed a different owner's capacity: %+v permit=%t %v", entry, permit, err)
		}
		created, err := first.Resolve(ctx, reserved, Physical{UID: "owner-capacity-uid", Kind: PhysicalRun})
		if err != nil || created.State != Created {
			t.Fatalf("settle winning dispatch: %+v %v", created, err)
		}
		if entry, permit, err := second.Reserve(ctx, waiting, PolicyAdmission{Gate: waiting.openGate()}); err != nil || !permit || entry.State != Reserved {
			t.Fatalf("observed dispatch did not release owner capacity: %+v permit=%t %v", entry, permit, err)
		}
		if pending, err := second.Pending(ctx, reserved.Scope); err != nil || len(pending) != 1 || pending[0] != created {
			t.Fatalf("created Job is still required for drain: %+v %v", pending, err)
		}
	})

	t.Run("exact closed successor fences an older reservation once", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("fenced")
		openPostgresJobGate(t, first, gate)
		if _, permit, err := first.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()}); err != nil || !permit {
			t.Fatalf("reserve predecessor: permit=%t %v", permit, err)
		}
		if permit, err := first.ClaimFence(ctx, gate, ticket); permit || !errors.Is(err, ErrStale) {
			t.Fatalf("old open epoch granted fence: permit=%t %v", permit, err)
		}
		adulterated := gate
		adulterated.Pair.Revision++
		adulterated.Pair.TargetsDigest = postgresJobTestDigest("c")
		if _, err := first.Close(ctx, adulterated); !errors.Is(err, ErrConflict) {
			t.Fatalf("digest change in one generation accepted: %v", err)
		}
		successor := nextPostgresJobGate(gate)
		if _, err := first.Close(ctx, successor); err != nil {
			t.Fatal(err)
		}
		if _, err := second.Close(ctx, gate); !errors.Is(err, ErrStale) {
			t.Fatalf("old gate close replay rewound floor: %v", err)
		}
		if _, err := second.Open(ctx, gate, postgresJobTestOpeningPermit(gate)); !errors.Is(err, ErrStale) {
			t.Fatalf("old gate opened again: %v", err)
		}
		if _, err := second.Open(ctx, successor, postgresJobTestOpeningPermit(successor)); !errors.Is(err, ErrDenied) {
			t.Fatalf("unresolved reservation failed to block opening: %v", err)
		}
		const booleanOnly = `UPDATE iori_job_ledger.runs SET fence_claimed = true WHERE ` + runKeyPredicate
		var rejected *pgconn.PgError
		if _, err := first.pool.Exec(ctx, booleanOnly, postgresRunKeyArgs(ticket.Key)...); !errors.As(err, &rejected) || rejected.Code != "23514" {
			t.Fatalf("updated journal accepted a claim with missing Audit-ID: %v", err)
		}
		issued := make(chan FenceDispatch, 2)
		requireOnePostgresJobPermit(t, racePostgresJobPermits(first, second, func(s *Postgres) (bool, error) {
			dispatch, err := s.ClaimFenceDispatch(ctx, successor, ticket)
			if dispatch != (FenceDispatch{}) {
				issued <- dispatch
			}
			return dispatch != (FenceDispatch{}), err
		}))
		dispatch := <-issued
		if dispatch.Gate != successor || !dispatch.valid(ticket) {
			t.Fatalf("dispatch is missing its exact successor or Audit-ID: %+v", dispatch)
		}
		if current, err := first.Read(ctx, ticket.Key); err != nil || current == nil || !current.FenceClaimed ||
			current.State != Reserved || current.FenceDispatch != dispatch {
			t.Fatalf("claimed dispatch state: %+v %v", current, err)
		}
		const replaceAuditID = `UPDATE iori_job_ledger.runs SET fence_dispatch_audit_id = pg_catalog.gen_random_uuid() WHERE ` + runKeyPredicate
		if _, err := first.pool.Exec(ctx, replaceAuditID, postgresRunKeyArgs(ticket.Key)...); !errors.As(err, &rejected) || rejected.Code != "23514" {
			t.Fatalf("runtime rewrote a claimed Audit-ID: %v", err)
		}
		fence := Physical{UID: "fence-uid", Kind: PhysicalFence}
		if entry, err := second.Resolve(ctx, ticket, fence); err != nil || entry.State != Fenced || entry.Object != fence || entry.FenceDispatch != dispatch {
			t.Fatalf("durable fence observation: %+v %v", entry, err)
		}
		checkpointPostgresJobGate(t, second, successor)
		if opened, err := second.Open(ctx, successor, postgresJobTestOpeningPermit(successor)); err != nil || !opened.Open {
			t.Fatalf("settled successor: %+v %v", opened, err)
		}
		if _, err := second.Close(ctx, nextPostgresJobGate(successor)); err != nil {
			t.Fatal(err)
		}
		if current, err := second.ReadSlot(ctx, ticket.Slot); err != nil || current == nil || current.FenceDispatch != dispatch {
			t.Fatalf("advancing the gate changed the historical dispatch: %+v %v", current, err)
		}
	})

	t.Run("WAL failure consumes permission without releasing it", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("wal")
		openPostgresJobGate(t, first, gate)
		wal.reject.Store(true)
		t.Cleanup(func() { wal.reject.Store(false) })
		if _, permit, err := first.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()}); permit || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed reservation permit=%t %v", permit, err)
		}
		if got, err := first.ReadGate(ctx, gate.Scope); got != nil || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed read leaked gate: %+v %v", got, err)
		}
		wal.reject.Store(false)
		if entry, permit, err := second.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()}); err != nil || permit || entry.State != Reserved {
			t.Fatalf("replay dispatched already committed reservation: %+v permit=%t %v", entry, permit, err)
		}
		successor := nextPostgresJobGate(gate)
		if _, err := first.Close(ctx, successor); err != nil {
			t.Fatal(err)
		}
		wal.reject.Store(true)
		if dispatch, err := first.ClaimFenceDispatch(ctx, successor, ticket); dispatch != (FenceDispatch{}) || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed fence permit=%+v %v", dispatch, err)
		}
		wal.reject.Store(false)
		if current, err := second.ReadSlot(ctx, ticket.Slot); err != nil || current == nil || !current.FenceClaimed ||
			current.FenceDispatch.Gate != successor || !current.FenceDispatch.valid(ticket) {
			t.Fatalf("ambiguous commit lost its durable identity: %+v %v", current, err)
		}
		if dispatch, err := second.ClaimFenceDispatch(ctx, successor, ticket); dispatch != (FenceDispatch{}) || err != nil {
			t.Fatalf("release after uncertain claim: permit=%+v %v", dispatch, err)
		}
		if _, err := second.Open(ctx, successor, postgresJobTestOpeningPermit(successor)); !errors.Is(err, ErrDenied) {
			t.Fatalf("claimed permission bypassed physical uncertainty: %v", err)
		}
	})

	t.Run("pending enumeration is bounded and fails closed", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("overflow")
		openPostgresJobGate(t, first, gate)
		const markCreated = `UPDATE iori_job_ledger.runs SET state = 'created', object_uid = $5 WHERE ` + runKeyPredicate
		var seed pgx.Batch
		for sequence := 0; sequence <= maxPostgresPending; sequence++ {
			candidate := ticket
			candidate.Key.RunKey = fmt.Sprintf("%s-%d", ticket.Key.RunKey, sequence)
			candidate.Slot.Name = fmt.Sprintf("%s-%d", ticket.Slot.Name, sequence)
			seed.Queue(insertRun, append(postgresTicketArgs(candidate), int64(0))...)
			seed.Queue(markCreated, append(postgresRunKeyArgs(candidate.Key), fmt.Sprintf("created-uid-%d", sequence))...)
		}
		if err := first.pool.SendBatch(ctx, &seed).Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := second.Pending(ctx, gate.Scope); got != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("overflow returned a potentially actionable partial result: rows=%d %v", len(got), err)
		}
	})

	t.Run("database requires opening evidence", func(t *testing.T) {
		gate, _ := postgresJobTestTicket("no-opening-evidence")
		if closed, err := first.Close(ctx, gate); err != nil || closed != gate {
			t.Fatalf("install closed gate: %+v %v", closed, err)
		}
		if _, err := first.Open(ctx, gate, postgresJobTestOpeningPermit(gate)); !errors.Is(err, ErrDenied) {
			t.Fatalf("opening before the fence checkpoint: %v", err)
		}
		checkpointPostgresJobGate(t, first, gate)
		if _, err := first.Open(ctx, gate, OpeningPermit{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("opening with absent permit: %v", err)
		}
		const query = `UPDATE iori_job_ledger.gates SET is_open = true WHERE ` + gateKeyPredicate
		var rejected *pgconn.PgError
		if row, err := first.pool.Exec(ctx, query, postgresGateKeyArgs(gate.Scope)...); !errors.As(err, &rejected) || rejected.Code != "23514" {
			t.Fatalf("database opened without a permit: %s, %v", row, err)
		}
	})

	t.Run("database requires explicit base admission at opening and reservation", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("base-admission")
		if _, err := first.Close(ctx, gate); err != nil {
			t.Fatal(err)
		}
		checkpointPostgresJobGate(t, first, gate)
		permit := postgresJobTestOpeningPermit(gate)
		permit.Admission.PolicyGeneration = 3
		requireRejected := func(query string, args ...any) {
			t.Helper()
			var rejected *pgconn.PgError
			if _, err := first.pool.Exec(ctx, query, args...); !errors.As(err, &rejected) || rejected.Code != "23514" {
				t.Fatalf("database accepted absent or mismatched Job policy admission: %v", err)
			}
		}
		const oldOpen = `UPDATE iori_job_ledger.gates SET is_open = true, barrier_expires_at = $4, barrier_digest = $5
			WHERE ` + gateKeyPredicate
		requireRejected(oldOpen, append(postgresGateKeyArgs(gate.Scope), permit.ExpiresAt, permit.BarrierDigest)...)
		opened, err := first.Open(ctx, gate, permit)
		if err != nil || !opened.Open {
			t.Fatalf("open with base admission = %+v, %v", opened, err)
		}
		const oldInsert = `INSERT INTO iori_job_ledger.runs (` + ticketColumns + `)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)`
		requireRejected(oldInsert, postgresTicketArgs(ticket)...)
		requireRejected(insertRun, append(postgresTicketArgs(ticket), int64(2))...)
		if _, dispatch, err := second.Reserve(ctx, ticket, PolicyAdmission{}); dispatch || !errors.Is(err, ErrDenied) {
			t.Fatalf("missing admission reserved new run: %t, %v", dispatch, err)
		}
		mismatched := PolicyAdmission{Gate: opened, PolicyGeneration: 3}
		mismatched.Gate.Pair.Revision++
		if _, dispatch, err := second.Reserve(ctx, ticket, mismatched); dispatch || !errors.Is(err, ErrDenied) {
			t.Fatalf("different G/R reserved new run: %t, %v", dispatch, err)
		}
		if _, dispatch, err := second.Reserve(ctx, ticket, PolicyAdmission{Gate: opened, PolicyGeneration: 2}); dispatch || !errors.Is(err, ErrStale) {
			t.Fatalf("different policy generation reserved new run: %t, %v", dispatch, err)
		}
		admission := PolicyAdmission{Gate: opened, PolicyGeneration: 3}
		entry, dispatch, err := second.Reserve(ctx, ticket, admission)
		if err != nil || !dispatch || entry.Admission != admission {
			t.Fatalf("exact base reservation = %+v, %t, %v", entry, dispatch, err)
		}
		readback, err := first.ReadSlot(ctx, ticket.Slot)
		if err != nil || readback == nil || *readback != entry || !readback.HasBaseAdmission() {
			t.Fatalf("durable reservation missing matching policy admission: %+v, %v", readback, err)
		}
		if replay, dispatch, err := first.Reserve(ctx, ticket, PolicyAdmission{}); err != nil || dispatch || replay != entry {
			t.Fatalf("exact replay changed durable reservation = %+v, %t, %v", replay, dispatch, err)
		}
	})

	t.Run("database clock follows scope and row lock waits", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		scopeGate, _ := postgresJobTestTicket("scope-deadline")
		rowGate, _ := postgresJobTestTicket("row-deadline")
		otherGate, otherTicket := postgresJobTestTicket("independent-deadline")
		otherGate.Scope.Address = scopeGate.Scope.Address
		otherGate.Scope.TargetID = "independent-target"
		otherTicket.Scope = otherGate.Scope
		otherTicket.Key.Address = otherGate.Scope.Address
		for _, gate := range []Gate{scopeGate, rowGate, otherGate} {
			if _, err := first.Close(ctx, gate); err != nil {
				t.Fatal(err)
			}
			checkpointPostgresJobGate(t, first, gate)
		}

		scopeBlocker, err := first.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer scopeBlocker.Rollback(context.Background())
		if err := lockPostgresScope(ctx, scopeBlocker, scopeGate.Scope); err != nil {
			t.Fatal(err)
		}
		rowBlocker, err := first.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rowBlocker.Rollback(context.Background())
		const lockRow = `SELECT 1 FROM iori_job_ledger.gates WHERE ` + gateKeyPredicate + ` FOR NO KEY UPDATE`
		if _, err := rowBlocker.Exec(ctx, lockRow, postgresGateKeyArgs(rowGate.Scope)...); err != nil {
			t.Fatal(err)
		}

		permit := postgresJobTestOpeningPermit(scopeGate)
		const deadline = `SELECT pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()) + interval '5 seconds'`
		if err := admin.QueryRow(ctx, deadline).Scan(&permit.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		scopeResult := make(chan error, 1)
		go func() {
			_, err := second.Open(ctx, scopeGate, permit)
			scopeResult <- err
		}()
		rowResult := make(chan error, 1)
		go func() {
			// This SQL intentionally leaves the clock check to the row trigger.
			const open = `UPDATE iori_job_ledger.gates SET is_open = true, barrier_expires_at = $4, barrier_digest = $5, base_policy_generation = 0
				WHERE ` + gateKeyPredicate
			row, err := second.pool.Exec(ctx, open, append(postgresGateKeyArgs(rowGate.Scope), permit.ExpiresAt, permit.BarrierDigest)...)
			if err == nil && row.RowsAffected() != 0 {
				err = fmt.Errorf("database opened after the row lock wait: %s", row)
			}
			rowResult <- err
		}()
		awaitPostgresJobLock(t, ctx, admin, scopeBlocker.Conn().PgConn().PID(), permit.ExpiresAt)
		awaitPostgresJobLock(t, ctx, admin, rowBlocker.Conn().PgConn().PID(), permit.ExpiresAt)
		otherPermit := permit
		otherPermit.BarrierDigest = postgresJobTestDigest("9")
		otherPermit.Admission.Gate = otherGate
		opened, err := first.Open(ctx, otherGate, otherPermit)
		if err != nil || !opened.Open {
			t.Fatalf("a different scope was blocked while a fresh permit was available: %+v %v", opened, err)
		}
		if _, err := admin.Exec(ctx, `SELECT pg_catalog.pg_sleep_until($1)`, permit.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		if err := scopeBlocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := rowBlocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-scopeResult; !errors.Is(err, ErrStale) {
			t.Fatalf("expired while waiting for the scope lock: %v", err)
		}
		if err := <-rowResult; err != nil {
			t.Fatal(err)
		}
		for _, gate := range []Gate{scopeGate, rowGate} {
			if current, err := first.ReadGate(ctx, gate.Scope); err != nil || current == nil || *current != gate {
				t.Fatalf("expired opening changed the checkpointed epoch: %+v %v", current, err)
			}
			if current, err := second.Open(ctx, gate, postgresJobTestOpeningPermit(gate)); err != nil || !current.Open {
				t.Fatalf("fresh permit failed after expired opening: %+v %v", current, err)
			}
		}

		if replay, err := second.Open(ctx, otherGate, otherPermit); err != nil || replay != opened {
			t.Fatalf("replay lost the accepted epoch after its deadline: %+v %v", replay, err)
		}
		changedDigest, changedExpiry := otherPermit, otherPermit
		changedDigest.BarrierDigest = permit.BarrierDigest
		changedExpiry.ExpiresAt = otherPermit.ExpiresAt.Add(time.Second)
		for _, altered := range []OpeningPermit{changedDigest, changedExpiry} {
			if _, err := second.Open(ctx, otherGate, altered); !errors.Is(err, ErrConflict) {
				t.Fatalf("altered permit replay reached the accepted epoch: %v", err)
			}
		}
		if _, err := second.Open(ctx, otherGate, OpeningPermit{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted epoch replay did not require evidence: %v", err)
		}
		if _, allowed, err := second.Reserve(ctx, otherTicket, PolicyAdmission{Gate: otherTicket.openGate()}); err != nil || !allowed {
			t.Fatalf("deadline revoked an accepted epoch: allowed=%t %v", allowed, err)
		}
		const readEvidence = `SELECT fence_ready_at, barrier_expires_at, barrier_digest, base_policy_generation
			FROM iori_job_ledger.gates WHERE ` + gateKeyPredicate
		var checkpoint, expiresAt *time.Time
		var digest *string
		var policyGeneration *int64
		if err := admin.QueryRow(ctx, readEvidence, postgresGateKeyArgs(otherGate.Scope)...).Scan(&checkpoint, &expiresAt, &digest, &policyGeneration); err != nil ||
			checkpoint == nil || expiresAt == nil || !expiresAt.Equal(otherPermit.ExpiresAt) || digest == nil || *digest != otherPermit.BarrierDigest ||
			policyGeneration == nil || *policyGeneration != otherPermit.Admission.PolicyGeneration {
			t.Fatalf("stored evidence differs from the accepted permit: %v %v %v %v %v", checkpoint, expiresAt, digest, policyGeneration, err)
		}
		if _, err := second.Close(ctx, nextPostgresJobGate(otherGate)); err != nil {
			t.Fatal(err)
		}
		if err := admin.QueryRow(ctx, readEvidence, postgresGateKeyArgs(otherGate.Scope)...).Scan(&checkpoint, &expiresAt, &digest, &policyGeneration); err != nil ||
			checkpoint != nil || expiresAt != nil || digest != nil || policyGeneration != nil {
			t.Fatalf("advancing close retained previous evidence: %v %v %v %v %v", checkpoint, expiresAt, digest, policyGeneration, err)
		}
	})

	t.Run("runtime requires the opening deadline trigger body", func(t *testing.T) {
		var original string
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.pg_get_functiondef('iori_job_ledger.guard_gate()'::regprocedure)`).Scan(&original); err != nil {
			t.Fatal(err)
		}
		const substitute = `CREATE OR REPLACE FUNCTION iori_job_ledger.guard_gate()
			RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
			AS $$ BEGIN RETURN NEW; END $$`
		if _, err := admin.Exec(ctx, substitute); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec(ctx, original); err != nil {
				t.Error(err)
			}
		})
		if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("trigger with no deadline check passed PostgreSQL admission: %v", err)
		}
	})

	t.Run("runtime requires the new reservation guard", func(t *testing.T) {
		const adjust = `ALTER TABLE iori_job_ledger.runs %s TRIGGER guard_run_base_admission`
		if _, err := admin.Exec(ctx, fmt.Sprintf(adjust, "DISABLE")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec(ctx, fmt.Sprintf(adjust, "ENABLE ALWAYS")); err != nil {
				t.Error(err)
			}
		})
		if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("startup without a reservation policy guard: %v", err)
		}
	})

	t.Run("restricted login cannot mutate or drop binding", func(t *testing.T) {
		for _, query := range []string{
			`UPDATE iori_job_ledger.runs SET cluster_id = 'replaced'`,
			`UPDATE iori_job_ledger.gates SET account_id = 'replaced'`,
			`DELETE FROM iori_job_ledger.runs`,
			`ALTER TABLE iori_job_ledger.gates DISABLE TRIGGER guard_gate`,
		} {
			var denied *pgconn.PgError
			if _, err := first.pool.Exec(ctx, query); !errors.As(err, &denied) || denied.Code != "42501" {
				t.Fatalf("runtime may change journal protection using %q: %v", query, err)
			}
		}
		gate, ticket := postgresJobTestTicket("direct")
		if _, err := first.Close(ctx, gate); err != nil {
			t.Fatal(err)
		}
		var rejected *pgconn.PgError
		if _, err := first.pool.Exec(ctx, insertRun, append(postgresTicketArgs(ticket), int64(0))...); !errors.As(err, &rejected) || rejected.Code != "23514" {
			t.Fatalf("database allowed an initial reservation in a closed epoch: %v", err)
		}
		if _, err := admin.Exec(ctx, `GRANT UPDATE (cluster_id) ON iori_job_ledger.runs TO iori_job_ledger_test_login`); err != nil {
			t.Fatal(err)
		}
		if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("overprivileged role passed PostgreSQL admission: %v", err)
		}
		if _, err := admin.Exec(ctx, `REVOKE UPDATE (cluster_id) ON iori_job_ledger.runs FROM iori_job_ledger_test_login`); err != nil {
			t.Fatal(err)
		}
		const indexName = "iori_job_ledger.runs_one_reserved_owner"
		var indexDefinition string
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.pg_get_indexdef($1::text::regclass)`, indexName).Scan(&indexDefinition); err != nil {
			t.Fatal(err)
		}
		for _, query := range []string{
			`DROP INDEX ` + indexName,
			`CREATE UNIQUE INDEX runs_one_reserved_owner ON iori_job_ledger.runs
				(installation_id, environment_id, owner_id) WHERE state = 'fenced'`,
		} {
			if _, err := admin.Exec(ctx, query); err != nil {
				t.Fatal(err)
			}
			if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("missing or substituted dispatch index passed PostgreSQL admission after %q: %v", query, err)
			}
		}
		if _, err := admin.Exec(ctx, `DROP INDEX `+indexName); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, indexDefinition); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `ALTER TABLE iori_job_ledger.runs DROP CONSTRAINT runs_cluster_id_namespace_uid_object_name_key`); err != nil {
			t.Fatal(err)
		}
		if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("missing physical key passed PostgreSQL admission: %v", err)
		}
	})
}

func TestPostgresJobLedgerPreservesHistoricalFenceClaims(t *testing.T) {
	ctx := t.Context()
	config, admin := postgresJobLedgerFixture(t,
		readPostgresJobMigration(t, "20261205130000_job_ledger.sql"),
		readPostgresJobMigration(t, "20261205140000_job_outcomes.sql"))
	wal := new(postgresJobLedgerWAL)
	if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unmigrated ledger passed PostgreSQL admission: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	legacy := &Postgres{pool: pool, authority: wal}
	gate, ticket := postgresJobTestTicket("historical")
	openPostgresJobGate(t, legacy, gate)
	if _, err := pool.Exec(ctx, insertRun, append(postgresTicketArgs(ticket), int64(0))...); err != nil {
		t.Fatal(err)
	}
	successor := nextPostgresJobGate(gate)
	if _, err := legacy.Close(ctx, successor); err != nil {
		t.Fatal(err)
	}
	const legacyClaim = `UPDATE iori_job_ledger.runs SET fence_claimed = true WHERE ` + runKeyPredicate
	if _, err := pool.Exec(ctx, legacyClaim, postgresRunKeyArgs(ticket.Key)...); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"SET ROLE iori_job_ledger_test_owner",
		readPostgresJobMigration(t, "20261213020000_job_fence_dispatch.sql"), "RESET ROLE"} {
		if _, err := admin.Exec(ctx, query, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	ledger := openPostgresJobLedger(t, config, wal)
	if dispatch, err := ledger.ClaimFenceDispatch(ctx, successor, ticket); dispatch != (FenceDispatch{}) || err != nil {
		t.Fatalf("historical claim issued a new permit: %+v %v", dispatch, err)
	}
	fence := Physical{UID: "historical-fence", Kind: PhysicalFence}
	if entry, err := ledger.Resolve(ctx, ticket, fence); err != nil || !entry.FenceClaimed || entry.FenceDispatch != (FenceDispatch{}) ||
		entry.State != Fenced || entry.Object != fence {
		t.Fatalf("historical claim lost its retained outcome: %+v %v", entry, err)
	}
}

func TestPostgresJobLedgerRejectsTrialLayout(t *testing.T) {
	ctx := t.Context()
	_, admin := postgresJobLedgerFixture(t)
	for _, query := range []string{
		`DROP SCHEMA iori_job_ledger CASCADE`,
		`SET ROLE iori_job_ledger_test_owner`,
		`CREATE SCHEMA iori_job_ledger`,
		`CREATE TABLE iori_job_ledger.gates (is_open boolean NOT NULL)`,
		`INSERT INTO iori_job_ledger.gates (is_open) VALUES (true)`,
	} {
		if _, err := admin.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	migration := readPostgresJobMigration(t, "20261205130000_job_ledger.sql")
	var rejected *pgconn.PgError
	if _, err := admin.Exec(ctx, migration, pgx.QueryExecModeSimpleProtocol); !errors.As(err, &rejected) || rejected.Code != "55000" {
		t.Fatalf("earlier trial layout did not fail the migration preflight: %v", err)
	}
	if _, err := admin.Exec(ctx, `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	var unchanged bool
	const probe = `SELECT is_open AND pg_catalog.to_regclass('iori_job_ledger.runs') IS NULL FROM iori_job_ledger.gates`
	if err := admin.QueryRow(ctx, probe).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("migration preflight modified the prior journal: unchanged=%t, %v", unchanged, err)
	}
}

func TestPostgresJobLedgerStartupRedactsConnectionError(t *testing.T) {
	config, err := pgxpool.ParseConfig("host=127.0.0.1 user=iori_test dbname=iori_test sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cause := &pgconn.PgError{Code: "28P01", Message: "synthetic database connection detail"}
	config.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return cause }

	ledger, err := OpenPostgres(t.Context(), config, new(postgresJobLedgerWAL))
	if ledger != nil {
		ledger.Shutdown()
		t.Fatal("Job ledger opened after a connection failure")
	}
	var pgErr *pgconn.PgError
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, cause) || !errors.As(err, &pgErr) || pgErr != cause {
		t.Fatal("Job ledger startup error lost the availability status or PostgreSQL cause")
	}
	var stderr strings.Builder
	fmt.Fprintln(&stderr, err)
	if stderr.String() != "job effect evidence unavailable: connect to Job ledger primary\n" {
		t.Fatal("Job ledger startup error did not print the fixed diagnostic")
	}
}

func postgresJobTestDigest(hex string) string { return "sha256:" + strings.Repeat(hex, 64) }

func postgresJobTestOpeningPermit(gate Gate) OpeningPermit {
	return OpeningPermit{ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour),
		BarrierDigest: postgresJobTestDigest("8"), Admission: PolicyAdmission{Gate: gate}}
}

func postgresJobTestTicket(suffix string) (Gate, Ticket) {
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "application", EnvironmentID: "environment-" + suffix}
	scope := Scope{InstallationID: "installation", OwnerID: "owner", TargetID: "target", Address: address}
	gate := Gate{Scope: scope, Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: postgresJobTestDigest("a")}, ControllerID: "controller"}
	return gate, Ticket{
		Key:   Key{InstallationID: scope.InstallationID, Address: address, ComponentID: "component", RunKey: "run-key"},
		Scope: scope, Pair: gate.Pair, ControllerID: gate.ControllerID, DefinitionDigest: postgresJobTestDigest("b"),
		ChangeDigest: postgresJobTestDigest("c"), ImageDigest: postgresJobTestDigest("d"),
		Slot:      Slot{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: "namespace-uid", Name: "job-" + suffix},
		RunMarker: "run-" + strings.Repeat("a", 64), FenceMarker: "fence-" + strings.Repeat("b", 64),
	}
}

func nextPostgresJobGate(gate Gate) Gate {
	gate.Pair.Generation++
	gate.Pair.TargetsDigest = postgresJobTestDigest("e")
	gate.ControllerID = "successor-controller"
	return gate
}

func openPostgresJobGate(t *testing.T, ledger *Postgres, gate Gate) {
	t.Helper()
	if closed, err := ledger.Close(t.Context(), gate); err != nil || closed != gate {
		t.Fatalf("install closed gate: %+v %v", closed, err)
	}
	checkpointPostgresJobGate(t, ledger, gate)
	if open, err := ledger.Open(t.Context(), gate, postgresJobTestOpeningPermit(gate)); err != nil || !open.Open || open.Pair != gate.Pair {
		t.Fatalf("activate Job gate: %+v %v", open, err)
	}
}

func checkpointPostgresJobGate(t *testing.T, ledger *Postgres, gate Gate) {
	t.Helper()
	if checkpoint, err := ledger.ReadClosedFence(t.Context(), gate); err != nil || checkpoint.ReadyAt.IsZero() {
		t.Fatalf("record closed Job fence: %+v %v", checkpoint, err)
	}
}

func awaitPostgresJobLock(t *testing.T, ctx context.Context, admin *pgx.Conn, blocker uint32, deadline time.Time) {
	t.Helper()
	const query = `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS activity
		WHERE activity.wait_event_type = 'Lock' AND $1::integer = ANY(pg_catalog.pg_blocking_pids(activity.pid))),
		$2::timestamptz > pg_catalog.clock_timestamp()`
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting, fresh bool
		if err := admin.QueryRow(ctx, query, int32(blocker), deadline).Scan(&waiting, &fresh); err != nil {
			t.Fatal(err)
		}
		if !fresh {
			t.Fatal("opening permit expired before the database reported the lock wait")
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

type postgresJobPermit struct {
	allowed bool
	err     error
}

func racePostgresJobPermits(first, second *Postgres, claim func(*Postgres) (bool, error)) [2]postgresJobPermit {
	start := make(chan struct{})
	results := make(chan postgresJobPermit, 2)
	for _, ledger := range []*Postgres{first, second} {
		go func() {
			<-start
			allowed, err := claim(ledger)
			results <- postgresJobPermit{allowed: allowed, err: err}
		}()
	}
	close(start)
	return [2]postgresJobPermit{<-results, <-results}
}

func requireOnePostgresJobPermit(t *testing.T, results [2]postgresJobPermit) {
	t.Helper()
	if results[0].err != nil || results[1].err != nil || results[0].allowed == results[1].allowed {
		t.Fatalf("dispatch was not granted exactly once: %+v", results)
	}
}

type postgresJobLedgerWAL struct {
	reject    atomic.Bool
	confirmed atomic.Int64
}

func (*postgresJobLedgerWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "test-standby"}, nil
}

func (w *postgresJobLedgerWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	w.confirmed.Add(1)
	if w.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return ErrUnavailable
	}
	return nil
}

func openPostgresJobLedger(t *testing.T, config *pgxpool.Config, authority store.WALAuthority) *Postgres {
	t.Helper()
	ledger, err := OpenPostgres(t.Context(), config, authority)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Shutdown)
	return ledger
}

func postgresJobLedgerFixture(t *testing.T, contracts ...string) (*pgxpool.Config, *pgx.Conn) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires an isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	parse := func(user, database string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, user, database))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	const adminLogin = "iori_dl01_admin"
	const database = "iori_job_ledger_test"
	cluster, err := pgx.ConnectConfig(ctx, parse(adminLogin, "postgres").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cluster.Close(context.Background()) })
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	for _, query := range []string{
		`CREATE ROLE iori_job_ledger_runtime NOLOGIN`,
		`CREATE ROLE iori_job_ledger_test_owner NOLOGIN`,
		`CREATE ROLE iori_job_ledger_test_login LOGIN IN ROLE iori_job_ledger_runtime`,
		`CREATE DATABASE iori_job_ledger_test OWNER iori_job_ledger_test_owner`,
		`REVOKE ALL ON DATABASE iori_job_ledger_test FROM PUBLIC`,
		`GRANT CONNECT ON DATABASE iori_job_ledger_test TO iori_job_ledger_runtime`,
	} {
		if _, err := cluster.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, query := range []string{
			`DROP DATABASE iori_job_ledger_test`,
			`DROP ROLE iori_job_ledger_test_login`,
			`DROP ROLE iori_job_ledger_test_owner`,
			`DROP ROLE iori_job_ledger_runtime`,
		} {
			if _, err := cluster.Exec(context.Background(), query); err != nil {
				t.Error(err)
			}
		}
	})
	admin, err := pgx.ConnectConfig(ctx, parse(adminLogin, database).ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	if len(contracts) == 0 {
		for _, filename := range []string{"20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql", "20261213020000_job_fence_dispatch.sql"} {
			contract := readPostgresJobMigration(t, filename)
			contracts = append(contracts, contract, contract)
		}
	}
	queries := append([]string{`SET ROLE iori_job_ledger_test_owner`}, contracts...)
	queries = append(queries,
		`RESET ROLE`,
		`GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_ledger_runtime`,
	)
	for _, query := range queries {
		if _, err := admin.Exec(ctx, query, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("install job ledger schema: %v", err)
		}
	}
	return parse("iori_job_ledger_test_login", database), admin
}

func readPostgresJobMigration(t *testing.T, name string) string {
	t.Helper()
	migration, err := os.ReadFile("../../deploy/postgresql/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(migration)
}
