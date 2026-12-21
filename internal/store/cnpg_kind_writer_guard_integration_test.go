// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type cnpgKindStateFixture struct {
	admin                             *pgxpool.Pool
	first, second, uncertain, foreign *Store
}

func newCNPGKindStateFixture(t *testing.T, db, other string) cnpgKindStateFixture {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const login = "iori_api"
	ctx := t.Context()
	cluster := reservationFixturePool(t, socket, "iori_dl01_admin", "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+db)
	reservationFixtureExec(t, cluster, "CREATE ROLE "+login+" LOGIN")
	reservationFixtureExec(t, cluster, "CREATE ROLE "+other+" LOGIN")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + db, "DROP ROLE " + login, "DROP ROLE " + other} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up isolated CNPG state fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, "iori_dl01_admin", db)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, "GRANT iori_runtime TO "+login+", "+other)
	first, err := New(reservationFixturePool(t, socket, login, db), reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(reservationFixturePool(t, socket, login, db), reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := New(reservationFixturePool(t, socket, login, db), readinessFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := New(reservationFixturePool(t, socket, other, db), reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	return cnpgKindStateFixture{admin: admin, first: first, second: second, uncertain: uncertain, foreign: foreign}
}

func TestCNPGKindWriterGuardKeepsOneWALConfirmedTranscript(t *testing.T) {
	f := newCNPGKindStateFixture(t, "iori_cnpg_writer_guard_test", "iori_cnpg_guard_test_other")
	ctx := t.Context()
	admin, first, second, uncertain, foreign := f.admin, f.first, f.second, f.uncertain, f.foreign
	epoch, exchange := uuid.NewString(), uuid.NewString()
	challenge, receipts, lease := []byte("challenge transcript"), []byte("receipt transcript"), []byte("signed lease transcript")
	deadline := time.Now().Add(20 * time.Second).UTC().Truncate(time.Microsecond)
	noTime := time.Time{}
	advance := func(replica *Store, action, exchange, claim string, until time.Time, body []byte, target error) {
		t.Helper()
		if err := replica.AdvanceCNPGKindWriterGuard(ctx, epoch, action, exchange, claim, until, body); !errors.Is(err, target) {
			t.Fatalf("%s on %s: got %v want %v", action, exchange, err, target)
		}
	}
	advance(first, "open", exchange, "", deadline, challenge, ErrCNPGKindWriterGuardConflict)
	assertReservationSQLState(t, foreign.AdvanceCNPGKindWriterGuard(ctx, epoch, "request", "", "", noTime, nil), "42501")
	advance(first, "request", "", "", noTime, nil, nil)
	if err := uncertain.AdvanceCNPGKindWriterGuard(ctx, epoch, "open", exchange, "", deadline, challenge); err == nil {
		t.Fatal("opening returned success without WAL confirmation")
	}
	if state, err := uncertain.ReadCNPGKindWriterGuard(ctx, epoch); err == nil || len(state.Challenge) != 0 {
		t.Fatal("read returned unconfirmed durable state")
	}
	advance(second, "open", exchange, "", deadline, challenge, nil)
	advance(second, "open", exchange, "", deadline.Add(time.Second), challenge, ErrCNPGKindWriterGuardConflict)
	advance(second, "open", uuid.NewString(), "", deadline, challenge, ErrCNPGKindWriterGuardConflict)
	state, err := first.ReadCNPGKindWriterGuard(ctx, epoch)
	if err != nil || state.ExchangeID != exchange || !state.ExchangeUntil.Equal(deadline) || !bytes.Equal(state.Challenge, challenge) || state.Claimed {
		t.Fatalf("replica did not recover the exact challenge: %+v %v", state, err)
	}

	type claimResult struct {
		claim string
		err   error
	}
	claims := make(chan claimResult, 2)
	var concurrent sync.WaitGroup
	for _, replica := range []*Store{first, second} {
		concurrent.Go(func() {
			claim := uuid.NewString()
			claims <- claimResult{claim, replica.AdvanceCNPGKindWriterGuard(ctx, epoch, "claim", exchange, claim, noTime, nil)}
		})
	}
	concurrent.Wait()
	close(claims)
	winning, losing := "", ""
	for claim := range claims {
		switch {
		case claim.err == nil:
			if winning != "" {
				t.Fatal("concurrent writer claims both succeeded")
			}
			winning = claim.claim
		case errors.Is(claim.err, ErrCNPGKindWriterGuardConflict):
			losing = claim.claim
		default:
			t.Fatal(claim.err)
		}
	}
	if winning == "" || losing == "" {
		t.Fatal("expected exactly one writer claimant")
	}
	leaseUntil := time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	advance(first, "lease", exchange, "", leaseUntil, lease, ErrCNPGKindWriterGuardConflict)
	advance(first, "receipts", exchange, losing, noTime, receipts, ErrCNPGKindWriterGuardConflict)
	advance(second, "receipts", exchange, winning, noTime, receipts, nil)
	advance(first, "receipts", exchange, winning, noTime, receipts, nil)
	advance(first, "receipts", exchange, winning, noTime, []byte("changed"), ErrCNPGKindWriterGuardConflict)
	advance(second, "lease", exchange, "", leaseUntil, lease, nil)
	advance(first, "lease", exchange, "", leaseUntil, lease, nil)
	advance(first, "lease", exchange, "", leaseUntil.Add(time.Second), lease, ErrCNPGKindWriterGuardConflict)
	state, err = second.ReadCNPGKindWriterGuard(ctx, epoch)
	if err != nil || state.LeaseExchangeID != exchange || state.ExchangeID != exchange || !bytes.Equal(state.Lease, lease) ||
		!bytes.Equal(state.Receipts, receipts) || !state.Claimed ||
		!time.Now().Before(state.WitnessUntil) || state.WitnessUntil.After(time.Now().Add(8*time.Second)) {
		t.Fatalf("lease did not preserve the exact transcript and bounded witness: %+v %v", state, err)
	}
	if state, err := foreign.ReadCNPGKindWriterGuard(ctx, epoch); !hasSQLState(err, "42501") || state.ExchangeID != "" {
		t.Fatal("foreign login read a protected transcript", err)
	}
	if state, err := first.ReadCNPGKindWriterGuard(ctx, uuid.NewString()); err != nil || state.ExchangeID != "" {
		t.Fatal("another audit epoch read the original transcript", err)
	}
	if _, err := first.pool.Exec(ctx, "DELETE FROM iori.cnpg_kind_writer_guards"); !imageImportPrivilegeDenied(err) {
		t.Fatal("API directly wrote the guard table", err)
	}
	reservationFixtureExec(t, admin, `UPDATE iori.cnpg_kind_writer_guards SET lease_until = statement_timestamp() - interval '1 second',
		exchange_until = statement_timestamp() - interval '1 second', witness_until = statement_timestamp() - interval '1 second'`)
	advance(first, "witness", exchange, "", noTime, nil, ErrCNPGKindWriterGuardConflict)
	advance(first, "receipts", exchange, winning, noTime, receipts, ErrCNPGKindWriterGuardConflict)
	advance(first, "request", "", "", noTime, nil, nil)
	advance(first, "open", uuid.NewString(), "", deadline, challenge, nil)
	advance(second, "lease", exchange, "", leaseUntil, lease, ErrCNPGKindWriterGuardConflict)
}

func TestCNPGKindWriterGuardRotatesWithoutDroppingConfirmedLease(t *testing.T) {
	f := newCNPGKindStateFixture(t, "iori_cnpg_guard_rotation_test", "iori_cnpg_guard_rotation_other")
	ctx := t.Context()
	epoch, active, abandoned, next := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	challenge, receipts := []byte("challenge transcript"), []byte("receipt transcript")
	oldLease, nextLease := []byte("original signed lease"), []byte("newer signed lease")
	conflict := ErrCNPGKindWriterGuardConflict
	var noTime time.Time
	deadlineIn := func(duration time.Duration) time.Time {
		return time.Now().Add(duration).UTC().Truncate(time.Microsecond)
	}
	advance := func(replica *Store, action, id, claim string, until time.Time, body []byte, want error) {
		t.Helper()
		if err := replica.AdvanceCNPGKindWriterGuard(ctx, epoch, action, id, claim, until, body); !errors.Is(err, want) {
			t.Fatalf("%s on %s: got %v want %v", action, id, err, want)
		}
	}
	putReceipts := func(id string) {
		t.Helper()
		claim := uuid.NewString()
		advance(f.first, "claim", id, claim, noTime, nil, nil)
		advance(f.second, "receipts", id, claim, noTime, receipts, nil)
	}
	readLease := func(id string, body []byte, until time.Time) CNPGKindWriterGuardState {
		t.Helper()
		state, err := f.second.ReadCNPGKindWriterGuard(ctx, epoch)
		if err != nil || state.LeaseExchangeID != id || !bytes.Equal(state.Lease, body) {
			t.Fatalf("expected lease %s during rotation: %+v %v", id, state, err)
		}
		var storedUntil time.Time
		if err := f.admin.QueryRow(ctx, `SELECT lease_until FROM iori.cnpg_kind_writer_guards`).Scan(&storedUntil); err != nil || !storedUntil.Equal(until) {
			t.Fatalf("lease deadline changed: got %s want %s (%v)", storedUntil, until, err)
		}
		return state
	}

	oldUntil := deadlineIn(90 * time.Second)
	advance(f.first, "request", "", "", noTime, nil, nil)
	advance(f.second, "open", active, "", deadlineIn(20*time.Second), challenge, nil)
	putReceipts(active)
	advance(f.first, "lease", active, "", oldUntil, oldLease, nil)
	advance(f.first, "request", "", "", noTime, nil, nil)
	advance(f.second, "open", abandoned, "", deadlineIn(20*time.Second), challenge, conflict)

	// Move the active lease into its renewal window without waiting for expiry.
	var oldWitness time.Time
	if err := f.admin.QueryRow(ctx, `UPDATE iori.cnpg_kind_writer_guards SET
		lease_until = statement_timestamp() + interval '67 seconds', witness_until = statement_timestamp() + interval '1 second'
		RETURNING lease_until, witness_until`).Scan(&oldUntil, &oldWitness); err != nil {
		t.Fatal(err)
	}
	pendingUntil := deadlineIn(20 * time.Second)
	advance(f.second, "open", abandoned, "", pendingUntil, challenge, nil)
	state := readLease(active, oldLease, oldUntil)
	if state.ExchangeID != abandoned || !state.ExchangeUntil.Equal(pendingUntil) || !bytes.Equal(state.Challenge, challenge) ||
		state.Claimed || len(state.Receipts) != 0 || !state.WitnessUntil.Equal(oldWitness) {
		t.Fatalf("opening a renewal damaged the current lease or pending transcript: %+v", state)
	}
	if err := f.first.AdvanceCNPGKindWriterGuard(ctx, uuid.NewString(), "witness", active, "", noTime, nil); !errors.Is(err, conflict) {
		t.Fatalf("another audit epoch extended a lease: %v", err)
	}
	advance(f.first, "witness", abandoned, "", noTime, nil, conflict)
	advance(f.first, "witness", active, "", noTime, nil, nil)
	witnessUntil := readLease(active, oldLease, oldUntil).WitnessUntil
	if !witnessUntil.After(oldWitness) || witnessUntil.After(time.Now().Add(8*time.Second)) {
		t.Fatalf("active lease witness was not refreshed within its bound: %s", witnessUntil)
	}
	advance(f.second, "lease", active, "", oldUntil, oldLease, nil)
	advance(f.first, "lease", active, "", oldUntil, nextLease, conflict)
	advance(f.first, "lease", abandoned, "", deadlineIn(time.Minute), nextLease, conflict)
	putReceipts(abandoned)
	reservationFixtureExec(t, f.admin, `UPDATE iori.cnpg_kind_writer_guards SET exchange_until = statement_timestamp() - interval '1 second'`)
	advance(f.first, "lease", abandoned, "", deadlineIn(time.Minute), nextLease, conflict)
	if state := readLease(active, oldLease, oldUntil); !state.WitnessUntil.Equal(witnessUntil) {
		t.Fatalf("the failed renewal changed the old witness: %+v", state)
	}
	advance(f.first, "open", active, "", deadlineIn(20*time.Second), challenge, conflict)
	advance(f.first, "open", next, "", deadlineIn(20*time.Second), challenge, nil)
	putReceipts(next)
	advance(f.first, "lease", next, "", oldUntil, nextLease, conflict)
	advance(f.first, "lease", next, "", oldUntil.Add(-time.Second), nextLease, conflict)
	readLease(active, oldLease, oldUntil)

	nextUntil := deadlineIn(90 * time.Second)
	advance(f.uncertain, "lease", next, "", nextUntil, nextLease, ErrWALAuthorityUnavailable)
	advance(f.first, "lease", next, "", nextUntil, nextLease, nil)
	state = readLease(next, nextLease, nextUntil)
	if state.ExchangeID != next || !state.Claimed || !bytes.Equal(state.Receipts, receipts) || state.Requested ||
		!time.Now().Before(state.WitnessUntil) || state.WitnessUntil.After(time.Now().Add(8*time.Second)) {
		t.Fatalf("the confirmed renewal did not switch the complete lease: %+v", state)
	}
	advance(f.first, "witness", active, "", noTime, nil, conflict)
	advance(f.first, "lease", active, "", nextUntil.Add(time.Second), oldLease, conflict)
	advance(f.first, "lease", next, "", nextUntil.Add(time.Second), nextLease, conflict)

	reservationFixtureExec(t, f.admin, `UPDATE iori.cnpg_kind_writer_guards SET lease_until = statement_timestamp() + interval '67 seconds'`)
	advance(f.first, "request", "", "", noTime, nil, nil)
	advance(f.second, "open", abandoned, "", deadlineIn(20*time.Second), challenge, conflict)
	advance(f.second, "open", active, "", deadlineIn(20*time.Second), challenge, conflict)
	advance(f.second, "open", uuid.NewString(), "", deadlineIn(20*time.Second), challenge, nil)
	if _, err := f.first.pool.Exec(ctx, "DELETE FROM iori.cnpg_kind_writer_guard_nonces"); !imageImportPrivilegeDenied(err) {
		t.Fatal("API directly wrote the guard nonce history", err)
	}
}
