// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestPostgresJobOutcome(t *testing.T) {
	ctx := t.Context()
	config, admin := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first, second := openPostgresJobLedger(t, config, wal), openPostgresJobLedger(t, config, wal)

	reserve := func(t *testing.T, suffix string) (Gate, Ticket) {
		t.Helper()
		gate, ticket := postgresJobTestTicket(suffix)
		openPostgresJobGate(t, first, gate)
		gate.Open = true
		if _, permit, err := first.Reserve(ctx, ticket, PolicyAdmission{Gate: ticket.openGate()}); err != nil || !permit {
			t.Fatalf("reserve terminal test Job: permit=%t %v", permit, err)
		}
		return gate, ticket
	}
	bind := func(t *testing.T, ticket Ticket, uid string) Entry {
		t.Helper()
		entry, err := second.Resolve(ctx, ticket, Physical{UID: uid, Kind: PhysicalRun})
		if err != nil || entry.State != Created {
			t.Fatalf("bind real Job: %+v %v", entry, err)
		}
		return entry
	}
	completedAt := time.Now().Add(-time.Minute).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	outcome := TerminalOutcome{
		State: Succeeded, RuntimeImageDigest: postgresJobTestDigest("a"),
		ExecutionEvidenceRef: "execution-1", OutcomeRef: "result-1", CompletedAt: completedAt,
		Bindings: []OutcomeBinding{
			{Kind: "secret", ID: "ise-0123456789abcdefg", Version: "2", Slot: "TOKEN"},
			{Kind: "database", ID: "Db-A", Version: "Version_01", Slot: "DATABASE_URL"},
		},
	}
	const realUID = "bound-real-uid"

	t.Run("batch preserves positions and confirms results with one WAL call", func(t *testing.T) {
		gate, ticket := reserve(t, "terminal-batch")
		bind(t, ticket, realUID)
		if _, err := first.RecordOutcome(ctx, gate, ticket, realUID, outcome); err != nil {
			t.Fatal(err)
		}
		other := ticket
		other.Key.RunKey, other.Slot.Name = "second-run", "job-terminal-batch-second"
		if _, permit, err := first.Reserve(ctx, other, PolicyAdmission{Gate: other.openGate()}); !permit || err != nil {
			t.Fatalf("reserve second logical key: permit=%t %v", permit, err)
		}
		const otherUID = "second-bound-uid"
		bind(t, other, otherUID)
		if _, err := first.RecordOutcome(ctx, gate, other, otherUID, outcome); err != nil {
			t.Fatal(err)
		}
		keys := slices.Repeat([]Key{ticket.Key, other.Key}, 32)
		before := wal.confirmed.Load()
		results, err := second.ReadOutcomes(ctx, keys)
		if err != nil || len(results) != len(keys) || wal.confirmed.Load() != before+1 {
			t.Fatalf("64 reads need one WAL confirmation: results=%d confirmations=%d %v", len(results), wal.confirmed.Load()-before, err)
		}
		for i, record := range results {
			want := []string{realUID, otherUID}[i%2]
			if record == nil || record.Ticket.Key != keys[i] || record.JobUID != want {
				t.Fatalf("unexpected result at position %d: %+v", i, record)
			}
		}

		absent := ticket.Key
		absent.RunKey = "absent"
		before = wal.confirmed.Load()
		results, err = first.ReadOutcomes(ctx, []Key{absent, ticket.Key, absent})
		if err != nil || len(results) != 3 || results[0] != nil || results[1] == nil || results[2] != nil ||
			wal.confirmed.Load() != before+1 {
			t.Fatalf("missing positions were not confirmed in the same snapshot: %+v %v", results, err)
		}
		wal.reject.Store(true)
		results, err = second.ReadOutcomes(ctx, []Key{ticket.Key, absent})
		wal.reject.Store(false)
		if results != nil || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed snapshot returned partial results: %+v %v", results, err)
		}

		foreign, wrongInstallation := other.Key, other.Key
		foreign.Address.ProjectID, wrongInstallation.InstallationID = "foreign-project", "foreign-installation"
		before = wal.confirmed.Load()
		for _, invalid := range [][]Key{{ticket.Key, foreign}, {ticket.Key, wrongInstallation}, slices.Repeat([]Key{ticket.Key}, maxOutcomeReadKeys+1)} {
			if results, err := second.ReadOutcomes(ctx, invalid); results != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid batch returned data: %+v %v", results, err)
			}
		}
		if wal.confirmed.Load() != before {
			t.Fatal("invalid batch reached WAL authority")
		}
		absent.Address = foreign.Address
		if results, err := second.ReadOutcomes(ctx, []Key{absent, foreign}); results != nil || !errors.Is(err, ErrConflict) {
			t.Fatalf("noncanonical persisted address returned a partial batch: %+v %v", results, err)
		}
	})

	t.Run("only the exact created Job can report from the installed epoch", func(t *testing.T) {
		gate, ticket := reserve(t, "terminal-exact")
		if got, err := second.ReadOutcome(ctx, ticket.Key); got != nil || err != nil {
			t.Fatalf("reserved ticket returned an outcome: %+v %v", got, err)
		}
		if _, err := first.RecordOutcome(ctx, gate, ticket, realUID, outcome); !errors.Is(err, ErrConflict) {
			t.Fatalf("reserved ticket claimed terminal: %v", err)
		}
		bind(t, ticket, realUID)
		altered := ticket
		altered.ChangeDigest = postgresJobTestDigest("e")
		if _, err := first.RecordOutcome(ctx, gate, altered, realUID, outcome); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed ticket claimed terminal: %v", err)
		}
		if _, err := first.RecordOutcome(ctx, gate, ticket, "foreign-uid", outcome); !errors.Is(err, ErrConflict) {
			t.Fatalf("different UID claimed terminal: %v", err)
		}
		unknown := outcome
		unknown.State = State("unknown")
		if _, err := first.RecordOutcome(ctx, gate, ticket, realUID, unknown); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unknown result was recorded: %v", err)
		}
		successor, err := first.Close(ctx, nextPostgresJobGate(gate))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := second.RecordOutcome(ctx, gate, ticket, realUID, outcome); !errors.Is(err, ErrStale) {
			t.Fatalf("superseded epoch claimed terminal: %v", err)
		}
		if _, err := second.ReadClosedFence(ctx, successor); !errors.Is(err, ErrDenied) {
			t.Fatalf("unsettled Job released the checkpoint: %v", err)
		}
		record, err := second.RecordOutcome(ctx, successor, ticket, realUID, outcome)
		if err != nil || record.JobUID != realUID || record.Ticket != ticket || !record.Outcome.CompletedAt.Equal(completedAt) ||
			len(record.Outcome.Bindings) != 2 || record.Outcome.Bindings[0].Slot != "DATABASE_URL" {
			t.Fatalf("record terminal result from the closed successor: %+v %v", record, err)
		}
		checkpointPostgresJobGate(t, first, successor)
		opened, err := first.Open(ctx, successor, postgresJobTestOpeningPermit(successor))
		if err != nil || !opened.Open {
			t.Fatalf("terminal Job did not release successor: %+v %v", opened, err)
		}
		if pending, err := second.Pending(ctx, ticket.Scope); len(pending) != 0 || err != nil {
			t.Fatalf("terminal Job remained in the pending list: %+v %v", pending, err)
		}
		replay := outcome
		replay.CompletedAt = completedAt.In(time.FixedZone("other-offset", 3600))
		replay.Bindings = slices.Clone(record.Outcome.Bindings)
		exact, err := second.RecordOutcome(ctx, opened, ticket, realUID, replay)
		if err != nil || !record.Outcome.equal(exact.Outcome) {
			t.Fatalf("exact replay lost terminal evidence after opening: %+v %v", exact, err)
		}
		replay.CompletedAt = replay.CompletedAt.Add(time.Nanosecond)
		if _, err := second.RecordOutcome(ctx, opened, ticket, realUID, replay); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed nanosecond passed exact replay: %v", err)
		}
		alias := ticket.Key
		alias.Address.ProjectID = "foreign-project"
		if got, err := second.ReadOutcome(ctx, alias); got != nil || !errors.Is(err, ErrConflict) {
			t.Fatalf("aliased address read terminal history: %+v %v", got, err)
		}
		if _, err := first.Close(ctx, nextPostgresJobGate(opened)); err != nil {
			t.Fatal(err)
		}
		history, err := second.ReadOutcome(ctx, ticket.Key)
		if err != nil || history == nil || history.Ticket != ticket || history.JobUID != realUID ||
			!record.Outcome.equal(history.Outcome) || history.Outcome.CompletedAt.Location() != time.UTC {
			t.Fatalf("generation change lost terminal history: %+v %v", history, err)
		}
		retained, err := second.ReadSlot(ctx, ticket.Slot)
		if err != nil || retained == nil || retained.State != Created || retained.Object.UID != realUID {
			t.Fatalf("terminal result released ownership of the physical slot: %+v %v", retained, err)
		}
	})

	t.Run("competing pools record one outcome", func(t *testing.T) {
		gate, ticket := reserve(t, "terminal-race")
		bind(t, ticket, realUID)
		different := outcome
		different.State, different.OutcomeRef = Failed, "alternate-result"
		results := racePostgresJobPermits(first, second, func(ledger *Postgres) (bool, error) {
			proposed := outcome
			if ledger == second {
				proposed = different
			}
			result, err := ledger.RecordOutcome(ctx, gate, ticket, realUID, proposed)
			return result.Outcome.OutcomeRef == proposed.OutcomeRef, err
		})
		winner, loser := results[0], results[1]
		if !winner.allowed {
			winner, loser = loser, winner
		}
		if !winner.allowed || winner.err != nil || loser.allowed || !errors.Is(loser.err, ErrConflict) {
			t.Fatalf("competing terminal outcomes had no single winner: %+v", results)
		}
		got, err := first.ReadOutcome(ctx, ticket.Key)
		if err != nil || got == nil {
			t.Fatalf("winner not found: %+v %v", got, err)
		}
		replay, err := second.RecordOutcome(ctx, gate, ticket, realUID, got.Outcome)
		if err != nil || !replay.Outcome.equal(got.Outcome) {
			t.Fatalf("winning evidence did not replay: %+v %v", replay, err)
		}
	})

	t.Run("outcome waiting on the gate lock sees the new closed epoch", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		gate, ticket := reserve(t, "terminal-epoch-race")
		bind(t, ticket, realUID)
		blocker, err := first.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback(context.Background())
		if err := lockPostgresScope(ctx, blocker, gate.Scope); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			_, err := second.RecordOutcome(ctx, gate, ticket, realUID, outcome)
			result <- err
		}()
		deadline, _ := ctx.Deadline()
		awaitPostgresJobLock(t, ctx, admin, blocker.Conn().PgConn().PID(), deadline)
		next := nextPostgresJobGate(gate)
		const close = `UPDATE iori_job_ledger.gates SET generation = $4, targets_digest = $5, controller_id = $6,
			is_open = false, fence_ready_at = NULL, barrier_expires_at = NULL, barrier_digest = NULL
			WHERE ` + gateKeyPredicate
		if _, err := blocker.Exec(ctx, close, append(postgresGateKeyArgs(next.Scope), next.Pair.Generation,
			next.Pair.TargetsDigest, next.ControllerID)...); err != nil {
			t.Fatal(err)
		}
		if err := blocker.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, ErrStale) {
			t.Fatalf("waiting obsolete epoch could settle after close: %v", err)
		}
		if got, err := second.ReadOutcome(ctx, ticket.Key); got != nil || err != nil {
			t.Fatalf("stale epoch wrote terminal evidence: %+v %v", got, err)
		}
	})

	t.Run("write and historical read require remote WAL", func(t *testing.T) {
		gate, ticket := reserve(t, "terminal-wal")
		bind(t, ticket, realUID)
		standbyUnavailable := new(postgresJobLedgerWAL)
		standbyUnavailable.reject.Store(true)
		uncertain := openPostgresJobLedger(t, config, standbyUnavailable)
		if got, err := uncertain.RecordOutcome(ctx, gate, ticket, realUID, outcome); got.JobUID != "" || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed write returned terminal evidence: %+v %v", got, err)
		}
		if got, err := uncertain.ReadOutcome(ctx, ticket.Key); got != nil || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed read returned terminal evidence: %+v %v", got, err)
		}
		if got, err := uncertain.ReadOutcome(ctx, Key{ticket.Key.InstallationID, ticket.Key.Address, ticket.Key.ComponentID, "absent"}); got != nil ||
			!errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed read returned terminal absence: %+v %v", got, err)
		}
		changed := outcome
		changed.OutcomeRef = "different-after-uncertain-commit"
		if _, err := second.RecordOutcome(ctx, gate, ticket, realUID, changed); !errors.Is(err, ErrConflict) {
			t.Fatalf("uncertain commit allowed a replacement: %v", err)
		}
		if got, err := second.RecordOutcome(ctx, gate, ticket, realUID, outcome); err != nil || got.Outcome.OutcomeRef != outcome.OutcomeRef {
			t.Fatalf("exact replay did not recover confirmed result: %+v %v", got, err)
		}
	})

	t.Run("fence permit requires independent closure and a fence UID is never terminal", func(t *testing.T) {
		for _, physical := range []string{PhysicalRun, PhysicalFence} {
			t.Run(physical, func(t *testing.T) {
				gate, ticket := reserve(t, "terminal-fence-"+physical)
				successor, err := first.Close(ctx, nextPostgresJobGate(gate))
				if err != nil {
					t.Fatal(err)
				}
				if claimed, err := first.ClaimFence(ctx, successor, ticket); err != nil || !claimed {
					t.Fatalf("claim a fence dispatch: claimed=%t %v", claimed, err)
				}
				entry, err := second.Resolve(ctx, ticket, Physical{UID: realUID, Kind: physical})
				if err != nil || !entry.FenceClaimed {
					t.Fatalf("bind selected native Job: %+v %v", entry, err)
				}
				proposed := outcome
				if physical == PhysicalFence {
					proposed.FenceDispatchClosed = true
					if _, err := first.RecordOutcome(ctx, successor, ticket, realUID, proposed); !errors.Is(err, ErrConflict) {
						t.Fatalf("fence UID claimed terminal execution: %v", err)
					}
					return
				}

				if _, err := first.RecordOutcome(ctx, successor, ticket, realUID, proposed); !errors.Is(err, ErrDenied) {
					t.Fatalf("pending fence dispatch allowed terminal evidence: %v", err)
				}
				if got, err := second.ReadOutcome(ctx, ticket.Key); got != nil || err != nil {
					t.Fatalf("unproved closure wrote terminal evidence: %+v %v", got, err)
				}
				if _, err := second.ReadClosedFence(ctx, successor); !errors.Is(err, ErrDenied) {
					t.Fatalf("unproved closure released the checkpoint: %v", err)
				}
				proposed.FenceDispatchClosed = true
				if got, err := second.RecordOutcome(ctx, successor, ticket, realUID, proposed); err != nil || !got.Outcome.FenceDispatchClosed {
					t.Fatalf("proved fence closure did not unlock terminal result: %+v %v", got, err)
				}
				checkpointPostgresJobGate(t, first, successor)
			})
		}
	})

	t.Run("restricted runtime cannot rewrite the result or omit its invariants", func(t *testing.T) {
		gate, ticket := reserve(t, "terminal-sql")
		args := func(uid string, bindings []OutcomeBinding) []any {
			return append(postgresRunKeyArgs(ticket.Key), uid, string(Succeeded), outcome.RuntimeImageDigest,
				outcome.ExecutionEvidenceRef, outcome.OutcomeRef, completedAt, int16(0), bindings, false)
		}
		requireBadInsert := func(values []any) {
			t.Helper()
			var rejected *pgconn.PgError
			if _, err := first.pool.Exec(ctx, insertOutcome, values...); !errors.As(err, &rejected) || rejected.Code != "23514" {
				t.Fatalf("database accepted invalid terminal evidence: %v", err)
			}
		}
		requireBadInsert(args(realUID, []OutcomeBinding{}))
		bind(t, ticket, realUID)
		requireBadInsert(args("wrong-uid", []OutcomeBinding{}))
		requireBadInsert(args(realUID, []OutcomeBinding{outcome.Bindings[0], outcome.Bindings[0]}))
		badBinding := outcome.Bindings[0]
		badBinding.Version = "9223372036854775808"
		requireBadInsert(args(realUID, []OutcomeBinding{badBinding}))
		if _, err := first.RecordOutcome(ctx, gate, ticket, realUID, outcome); err != nil {
			t.Fatal(err)
		}
		for _, query := range []string{
			`UPDATE iori_job_ledger.outcomes SET outcome_ref = 'replaced'`,
			`DELETE FROM iori_job_ledger.outcomes`,
			`TRUNCATE iori_job_ledger.outcomes`,
			`ALTER TABLE iori_job_ledger.outcomes DISABLE TRIGGER guard_outcome`,
		} {
			var denied *pgconn.PgError
			if _, err := first.pool.Exec(ctx, query); !errors.As(err, &denied) || denied.Code != "42501" {
				t.Fatalf("runtime may alter terminal evidence using %q: %v", query, err)
			}
		}
		if _, err := admin.Exec(ctx, `GRANT UPDATE (outcome_ref) ON iori_job_ledger.outcomes TO iori_job_ledger_test_login`); err != nil {
			t.Fatal(err)
		}
		if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("outcome-rewrite privilege passed PostgreSQL admission: %v", err)
		}
		if _, err := admin.Exec(ctx, `REVOKE UPDATE (outcome_ref) ON iori_job_ledger.outcomes FROM iori_job_ledger_test_login`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `ALTER TABLE iori_job_ledger.outcomes ALTER COLUMN fence_dispatch_closed DROP NOT NULL`); err != nil {
			t.Fatal(err)
		}
		if ledger, err := OpenPostgres(ctx, config, wal); ledger != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("nullable fence closure passed PostgreSQL admission: %v", err)
		}
	})
}
