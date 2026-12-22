// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

func TestPostgresProjectionJournalOpenError(t *testing.T) {
	config, err := pgxpool.ParseConfig("postgres://fixture-user:fixture-password@fixture.invalid/fixture-db?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("PostgreSQL pre-connect failure at fixture.invalid for fixture-user with fixture-password")
	var called atomic.Bool
	config.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		called.Store(true)
		return cause
	}

	journal, err := OpenPostgresJournal(t.Context(), config, &journalTestWAL{})
	if journal != nil || !called.Load() || !errors.Is(err, ErrProjectionUnavailable) || errors.Is(err, cause) ||
		err.Error() != "open Vault projection SQL journal: unavailable" {
		t.Fatalf("journal open did not fail closed at the SQL stage: opened=%v hook_called=%v error=%v", journal != nil, called.Load(), err)
	}
}

func TestPostgresProjectionJournal(t *testing.T) {
	admin, observer, writerConfig, readerConfig := projectionJournalFixture(t)
	wal := &journalTestWAL{}
	wal.generation.Store(1)
	if _, _, err := wal.publishReaderGrants(t.Context(), observer); err != nil {
		t.Fatal(err)
	}
	openWriter := func(t *testing.T) *PostgresJournal {
		t.Helper()
		journal, err := OpenPostgresJournal(t.Context(), writerConfig, wal)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(journal.Close)
		return journal
	}
	first, second := openWriter(t), openWriter(t)
	reader, err := OpenPostgresReader(t.Context(), readerConfig, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	key := func(subject string) ProjectionKey {
		return ProjectionKey{InstallationID: "install", ProfileDigest: journalTestDigest("a"), SubjectID: subject}
	}
	initial, desired := journalTestDigest("b"), journalTestDigest("c")
	checked := func(context.Context) bool { return true }
	callback := func(digest string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return digest, nil }
	}
	apply := func(t *testing.T, journal *PostgresJournal, key ProjectionKey, digest string, expected int64) {
		t.Helper()
		got, err := journal.Apply(t.Context(), key, digest, checked, callback(digest))
		if err != nil || got != (Revision{Number: expected, Digest: digest}) {
			t.Fatalf("apply projection: %+v, %v", got, err)
		}
	}
	readClosed := func(t *testing.T, key ProjectionKey, wanted error) {
		t.Helper()
		if got, err := reader.ReadApplied(t.Context(), key); got != (Revision{}) || !errors.Is(err, wanted) ||
			errors.Is(err, ErrProjectionPending) != (wanted == ErrProjectionPending) {
			t.Fatalf("expected a closed projection, got %+v, %v", got, err)
		}
	}
	assertPending := func(t *testing.T, journal *PostgresJournal, key ProjectionKey) {
		t.Helper()
		got, err := journal.Apply(t.Context(), key, desired, checked, func(context.Context) (string, error) {
			t.Fatal("another application entered a pending subject")
			return "", nil
		})
		if got != (Revision{}) || !errors.Is(err, ErrProjectionPending) {
			t.Fatalf("pending fence was not enforced: %+v, %v", got, err)
		}
	}

	t.Run("durable_pending_closes_only_its_subject", func(t *testing.T) {
		key := key("user:parallel")
		readClosed(t, key, ErrProjectionNotReady)
		apply(t, first, key, initial, 1)
		type result struct {
			revision Revision
			err      error
		}
		entered, release, completed := make(chan uint64, 1), make(chan struct{}), make(chan result, 1)
		released := false
		defer func() {
			if !released {
				close(release)
			}
		}()
		before := wal.confirmations.Load()
		go func() {
			revision, err := first.Apply(t.Context(), key, desired, checked, func(context.Context) (string, error) {
				entered <- wal.confirmations.Load()
				<-release
				return desired, nil
			})
			completed <- result{revision, err}
		}()
		select {
		case confirmations := <-entered:
			if confirmations != before+2 {
				t.Fatal("callback started without confirmation of reservation and dispatch")
			}
		case result := <-completed:
			t.Fatalf("application did not enter the callback: %+v", result)
		case <-time.After(5 * time.Second):
			t.Fatal("application did not enter the callback")
		}
		readClosed(t, key, ErrProjectionPending)
		assertPending(t, second, key)
		other := key
		other.SubjectID = "service_account:parallel"
		apply(t, second, other, initial, 1)
		close(release)
		released = true
		select {
		case result := <-completed:
			if result.err != nil || result.revision != (Revision{Number: 2, Digest: desired}) {
				t.Fatalf("application did not settle its exact revision: %+v", result)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("application did not settle")
		}
		if got, err := reader.ReadApplied(t.Context(), key); err != nil || got != (Revision{Number: 2, Digest: desired}) {
			t.Fatalf("independent reader did not observe the exact revision: %+v, %v", got, err)
		}
	})

	t.Run("lost_pending_confirmation_dispatches_no_mutation", func(t *testing.T) {
		key := key("user:pending-unconfirmed")
		wal.reject.Store(true)
		defer wal.reject.Store(false)
		got, err := first.Apply(t.Context(), key, initial, checked, func(context.Context) (string, error) {
			t.Fatal("unconfirmed pending revision authorized a native mutation")
			return "", nil
		})
		if got != (Revision{}) || !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("unconfirmed application returned a result: %+v, %v", got, err)
		}
		readClosed(t, key, ErrProjectionUnavailable)
		wal.reject.Store(false)
		readClosed(t, key, ErrProjectionPending)
		apply(t, openWriter(t), key, initial, 1)
	})

	t.Run("restart_rechecks_identity_before_applying", func(t *testing.T) {
		key, _, native, source, original := projectionFixture(t)
		source.rules = []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
		_, desired, err := original.compileDesired(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		previous := openWriter(t)
		reserved, err := previous.ReserveProjection(t.Context(), key, desired.digest, id)
		if err != nil {
			t.Fatal(err)
		}
		readClosed(t, key, ErrProjectionPending)
		restarted, err := NewReconciler(original.reader.config, openWriter(t), native, source)
		if err != nil {
			t.Fatal(err)
		}
		subject := native.subject
		native.subject.EntityID = "another-subject"
		got, err := restarted.Reconcile(t.Context(), key)
		if got != (Revision{}) || !errors.Is(err, ErrProjectionUnchanged) || len(native.writes) != 0 {
			t.Fatalf("replacement controller admitted another subject: %+v, %v, writes=%d", got, err, len(native.writes))
		}
		readClosed(t, key, ErrProjectionNotReady)
		if err := previous.StartProjection(t.Context(), key, reserved, id); !errors.Is(err, ErrProjectionPending) {
			t.Fatalf("the former controller started a closed revision: %v", err)
		}
		native.subject = subject
		got, err = restarted.Reconcile(t.Context(), key)
		want := Revision{Number: reserved.Number + 1, Digest: reserved.Digest}
		if got != want || err != nil || len(native.writes) != 1 {
			t.Fatalf("replacement did not apply the authorized policy: %+v, %v, writes=%d", got, err, len(native.writes))
		}
		if repeat, err := restarted.Reconcile(t.Context(), key); repeat != want || err != nil || len(native.writes) != 1 {
			t.Fatalf("repeat projected a second native effect: %+v, %v, writes=%d", repeat, err, len(native.writes))
		}
	})

	t.Run("restart_applies_the_original_revision_and_never_repeats_an_uncertain_write", func(t *testing.T) {
		for _, lostWrite := range []bool{false, true} {
			key, _, native, source, original := projectionFixture(t)
			key.SubjectID = "user:restart-before-native-write"
			if lostWrite {
				key.SubjectID = "user:lost-after-native-write"
			}
			source.key = key
			native.subject.EffectivePolicies = []string{PolicyName(key)}
			source.rules = []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
			_, desired, err := original.compileDesired(t.Context(), key)
			if err != nil {
				t.Fatal(err)
			}
			id := uuid.New()
			reserved, err := first.ReserveProjection(t.Context(), key, desired.digest, id)
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewReconciler(original.reader.config, openWriter(t), native, source)
			if err != nil {
				t.Fatal(err)
			}
			source.err = ErrProjectionUnavailable
			if got, err := restarted.Reconcile(t.Context(), key); got != (Revision{}) ||
				!errors.Is(err, ErrProjectionUnavailable) || len(native.writes) != 0 {
				t.Fatalf("unavailable authorization returned %+v, %v, writes=%d", got, err, len(native.writes))
			}
			readClosed(t, key, ErrProjectionPending)
			source.err = nil
			native.failWrite = lostWrite
			var wantErr error
			want := reserved
			if lostWrite {
				want, wantErr = Revision{}, ErrProjectionUnavailable
			}
			if got, err := restarted.Reconcile(t.Context(), key); got != want || !errors.Is(err, wantErr) || len(native.writes) != 1 {
				t.Fatalf("lost_write=%v restart = %+v, %v, writes=%d", lostWrite, got, err, len(native.writes))
			}
			native.failWrite = false
			if lostWrite {
				wantErr = ErrProjectionPending
				readClosed(t, key, ErrProjectionPending)
			}
			repeated, err := NewReconciler(original.reader.config, openWriter(t), native, source)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := repeated.Reconcile(t.Context(), key); got != want || !errors.Is(err, wantErr) || len(native.writes) != 1 {
				t.Fatalf("lost_write=%v repeat = %+v, %v, writes=%d", lostWrite, got, err, len(native.writes))
			}
		}
	})

	t.Run("control_does_not_grant_dispatch_on_the_legacy_request", func(t *testing.T) {
		key := key("user:acl-control")
		control := Control{InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest, Journal: first}
		command := journalCommand{Key: key, Digest: desired, Attempt: uuid.NewString()}
		if got, err := control.journal(t.Context(), ReservePath, command); got != (journalReply{}) ||
			!errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("legacy command returned %+v, %v", got, err)
		}
		readClosed(t, key, ErrProjectionNotReady)
		command.State = "reserve"
		reserved, err := control.journal(t.Context(), ReservePath, command)
		if reserved != (journalReply{State: "confirmed", Revision: Revision{Number: 1, Digest: desired}}) || err != nil {
			t.Fatalf("reservation returned %+v, %v", reserved, err)
		}
		readClosed(t, key, ErrProjectionPending)
		command.Number, command.State = reserved.Revision.Number, "applied"
		if _, err := control.journal(t.Context(), SettlePath, command); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("unstarted command settled: %v", err)
		}
		command.State = "start"
		if got, err := control.journal(t.Context(), ReservePath, command); got != reserved || err != nil {
			t.Fatalf("dispatch returned %+v, %v", got, err)
		}
		command.State = "applied"
		if got, err := control.journal(t.Context(), SettlePath, command); got != reserved || err != nil {
			t.Fatalf("settlement returned %+v, %v", got, err)
		}
	})

	t.Run("reservation_can_be_replaced_before_dispatch", func(t *testing.T) {
		key := key("user:replacement")
		previous, next := uuid.New(), uuid.New()
		firstRevision, err := first.ReserveProjection(t.Context(), key, initial, previous)
		if err != nil {
			t.Fatal(err)
		}
		replacement, err := second.ReserveProjection(t.Context(), key, initial, next)
		if replacement != firstRevision || err != nil {
			t.Fatalf("same digest did not resume the exact reservation: %+v, %v", replacement, err)
		}
		if err := first.StartProjection(t.Context(), key, firstRevision, previous); !errors.Is(err, ErrProjectionPending) {
			t.Fatalf("superseded reservation started: %v", err)
		}
		readClosed(t, key, ErrProjectionPending)
		apply(t, openWriter(t), key, desired, firstRevision.Number+1)
		if err := second.StartProjection(t.Context(), key, replacement, next); !errors.Is(err, ErrProjectionPending) {
			t.Fatalf("obsolete desired revision started: %v", err)
		}
		var previousState string
		if err := admin.QueryRow(t.Context(), `SELECT state FROM iori_vault_projection.revisions
			WHERE subject_id = $1 AND revision = $2`, key.SubjectID, firstRevision.Number).Scan(&previousState); err != nil || previousState != "disabled" {
			t.Fatalf("previous reservation history = %q, %v", previousState, err)
		}
	})

	t.Run("concurrent_takeover_and_start_authorize_one_dispatch", func(t *testing.T) {
		key := key("user:concurrent-start")
		oldID, newID := uuid.New(), uuid.New()
		pending, err := first.ReserveProjection(t.Context(), key, desired, oldID)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-start
			results <- first.StartProjection(t.Context(), key, pending, oldID)
		}()
		go func() {
			<-start
			reserved, err := second.ReserveProjection(t.Context(), key, desired, newID)
			if err == nil {
				err = second.StartProjection(t.Context(), key, reserved, newID)
			}
			results <- err
		}()
		close(start)
		firstResult, secondResult := <-results, <-results
		if !((firstResult == nil && errors.Is(secondResult, ErrProjectionPending)) ||
			(secondResult == nil && errors.Is(firstResult, ErrProjectionPending))) {
			t.Fatalf("concurrent dispatches = %v and %v, want one permission", firstResult, secondResult)
		}
		readClosed(t, key, ErrProjectionPending)
	})

	t.Run("older_pending_rows_stay_closed", func(t *testing.T) {
		key := key("user:legacy")
		execJournalSQL(t, admin, `INSERT INTO iori_vault_projection.revisions
			(installation_id, profile_digest, subject_id, revision, projection_digest, attempt_id, state)
			VALUES ($1, $2, $3, 1, $4, $5, 'pending')`, key.InstallationID, key.ProfileDigest, key.SubjectID, desired, uuid.New())
		readClosed(t, key, ErrProjectionPending)
		assertPending(t, first, key)
	})

	t.Run("unconfirmed_start_cancels_only_the_unused_attempt", func(t *testing.T) {
		key := key("user:start-unconfirmed")
		defer wal.reject.Store(false)
		journal := &unconfirmedStartJournal{ApplicationJournal: first, wal: wal}
		got, err := first.unused.applyReserved(t.Context(), journal, key, desired, checked, func(context.Context) (string, error) {
			t.Fatal("unconfirmed dispatch authorized a native mutation")
			return "", nil
		})
		if got != (Revision{}) || !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("unconfirmed dispatch returned a result: %+v, %v", got, err)
		}
		wal.reject.Store(false)
		readClosed(t, key, ErrProjectionNotReady)
		apply(t, openWriter(t), key, desired, 2)
	})

	t.Run("restart_during_authorization_fences_old_dispatch_and_cancellation", func(t *testing.T) {
		key := key("user:recheck")
		for _, allowed := range []bool{false, true} {
			var replacement Revision
			nextID := uuid.New()
			check := func(ctx context.Context) bool {
				var err error
				replacement, err = second.ReserveProjection(ctx, key, desired, nextID)
				if err != nil {
					t.Fatalf("reservation was locked while checking IAM: %v", err)
				}
				return allowed
			}
			got, err := first.Apply(t.Context(), key, desired, check, func(context.Context) (string, error) {
				t.Fatal("superseded attempt executed a native mutation")
				return "", nil
			})
			expected := errReservationConflict
			if allowed {
				expected = ErrProjectionPending
			}
			if got != (Revision{}) || err != expected {
				t.Fatalf("superseded attempt returned %+v, %v", got, err)
			}
			readClosed(t, key, ErrProjectionPending)
			if err := second.StartProjection(t.Context(), key, replacement, nextID); err != nil {
				t.Fatalf("former owner cancelled the replacement: %v", err)
			}
			if err := second.SettleProjection(t.Context(), key, replacement, nextID, false); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("revocation_during_start_prevents_native_write", func(t *testing.T) {
		for _, changeIdentity := range []bool{false, true} {
			key, _, native, source, original := projectionFixture(t)
			key.SubjectID = "user:revoked-during-start"
			if changeIdentity {
				key.SubjectID = "user:rebound-during-start"
			}
			source.key = key
			source.rules = []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
			native.subject.EffectivePolicies = []string{PolicyName(key)}
			started := false
			writer := &afterStartJournal{ApplicationJournal: first, after: func() {
				started = true
				if changeIdentity {
					native.subject.EntityID = "replacement"
				} else {
					source.rules = nil
				}
			}}
			reconciler, err := NewReconciler(original.reader.config, writer, native, source)
			if err != nil {
				t.Fatal(err)
			}
			got, err := reconciler.Reconcile(t.Context(), key)
			if !started || got != (Revision{}) || !errors.Is(err, ErrProjectionUnchanged) || len(native.writes) != 0 {
				t.Fatalf("started=%v, changed identity=%v, revision=%+v, err=%v, writes=%d", started, changeIdentity, got, err, len(native.writes))
			}
			readClosed(t, key, ErrProjectionNotReady)
		}
	})

	t.Run("cancel_before_start_rejects_delayed_dispatch", func(t *testing.T) {
		key := key("user:cancel-start")
		nonce := uuid.New()
		id := digestUUID(nonce[:])
		revision, err := first.ReserveProjection(t.Context(), key, desired, id)
		if err != nil {
			t.Fatal(err)
		}
		control := Control{InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest, Journal: first}
		command := journalCommand{Key: key, Number: revision.Number, Digest: revision.Digest, CancelNonce: id.String(), State: "cancel"}
		// A normal reserve or start call never carries the cancellation nonce.
		if result, err := control.journal(t.Context(), SettlePath, command); err != nil || result != (journalReply{State: "conflict"}) {
			t.Fatalf("public handle cancelled an operation: %+v, %v", result, err)
		}
		command.CancelNonce = nonce.String()
		if _, err := control.journal(t.Context(), ReservePath, command); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("cancellation accepted on reservation path: %v", err)
		}
		command.Attempt = id.String()
		if _, err := control.journal(t.Context(), SettlePath, command); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("mixed cancellation and settlement accepted: %v", err)
		}
		command.Attempt = ""
		readClosed(t, key, ErrProjectionPending)
		for range 2 {
			if result, err := control.journal(t.Context(), SettlePath, command); err != nil || result != (journalReply{State: "confirmed", Revision: revision}) {
				t.Fatalf("cancellation did not converge: %+v, %v", result, err)
			}
		}
		if err := first.StartProjection(t.Context(), key, revision, id); !errors.Is(err, ErrProjectionPending) {
			t.Fatalf("delayed start escaped cancellation: %v", err)
		}
		readClosed(t, key, ErrProjectionNotReady)
		apply(t, openWriter(t), key, desired, 2)
		if err := second.cancelUnused(t.Context(), key, revision, nonce); err != errReservationConflict {
			t.Fatalf("old cancellation accepted for a newer head: %v", err)
		}
	})

	t.Run("WAL_generation_changes_after_start_commit_before_confirm", func(t *testing.T) {
		key := key("user:confirm-after-failover")
		generation := wal.generation.Load()
		result, err := first.Apply(t.Context(), key, desired, func(context.Context) bool {
			wal.advanceOnConfirm.Store(true)
			return true
		}, func(context.Context) (string, error) {
			t.Fatal("unconfirmed start invoked OpenBao after WAL failover")
			return "", nil
		})
		if err != ErrProjectionUnavailable || result != (Revision{}) || wal.generation.Load() != generation+1 {
			t.Fatalf("unexpected effect on failover: %+v, %v, generation %d", result, err, wal.generation.Load())
		}
		var started bool
		var state string
		if err := admin.QueryRow(t.Context(), `SELECT effect_started, state FROM iori_vault_projection.revisions
			WHERE subject_id = $1 AND revision = 1`, key.SubjectID).Scan(&started, &state); err != nil || !started || state != "disabled" {
			t.Fatalf("unconfirmed committed start: started=%v state=%s err=%v", started, state, err)
		}
		readClosed(t, key, ErrProjectionNotReady)
		apply(t, openWriter(t), key, desired, 2)
	})

	t.Run("next_pass_retries_only_an_undispatched_attempt_after_WAL_recovers", func(t *testing.T) {
		subject := key("user:primary-outage")
		defer wal.unavailable.Store(false)
		never := func(context.Context) (string, error) {
			t.Fatal("native write during a primary outage")
			return "", nil
		}
		got, err := first.Apply(t.Context(), subject, desired, func(context.Context) bool {
			wal.losePrimaryOnConfirm.Store(true)
			return true
		}, never)
		if got != (Revision{}) || err != ErrProjectionUnavailable || !wal.unavailable.Load() {
			t.Fatalf("start did not lose its approval: %+v, %v", got, err)
		}
		if _, err := first.Apply(t.Context(), subject, desired, checked, never); err != ErrProjectionUnavailable {
			t.Fatalf("controller discarded unresolved cleanup while WAL unavailable: %v", err)
		}
		wal.unavailable.Store(false)
		readClosed(t, subject, ErrProjectionPending)
		assertPending(t, second, subject)
		apply(t, first, key("user:independent"), desired, 1)
		readClosed(t, subject, ErrProjectionPending)
		// The fresh desired state changed during the outage. Reconcile
		// it on a new revision after closing the unused start.
		apply(t, first, subject, initial, 2)
		if len(first.unused.pending[subject]) != 0 {
			t.Fatal("retained cancellation after recovery")
		}
	})

	t.Run("only_the_original_writer_can_cancel_after_a_WAL_change", func(t *testing.T) {
		other := writerConfig.Copy()
		other.ConnConfig.User = "iori_vault_projection_other"
		foreign, err := OpenPostgresJournal(t.Context(), other, wal)
		if err != nil {
			t.Fatal(err)
		}
		defer foreign.Close()
		if first.writer.DatabaseOID == 0 || first.writer.LoginOID == 0 || first.writer != second.writer ||
			foreign.writer.DatabaseOID != first.writer.DatabaseOID || foreign.writer.LoginOID == first.writer.LoginOID {
			t.Fatalf("writer scope was not taken from PostgreSQL: %+v, %+v, %+v", first.writer, second.writer, foreign.writer)
		}
		key := key("user:writer-scope")
		nonce := uuid.New()
		id := digestUUID(nonce[:])
		revision, err := first.ReserveProjection(t.Context(), key, desired, id)
		if err != nil || first.StartProjection(t.Context(), key, revision, id) != nil {
			t.Fatalf("cannot establish the original attempt: %v", err)
		}
		if err := foreign.SettleProjection(t.Context(), key, revision, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("different writer published the result: %v", err)
		}
		wal.generation.Add(1)
		if err := foreign.cancelUnused(t.Context(), key, revision, nonce); err != errReservationConflict {
			t.Fatalf("different writer cancelled an attempt: %v", err)
		}
		readClosed(t, key, ErrProjectionPending)
		if err := second.cancelUnused(t.Context(), key, revision, nonce); err != nil {
			t.Fatalf("another API replica could not cancel the unused attempt: %v", err)
		}
		readClosed(t, key, ErrProjectionNotReady)
	})

	t.Run("lost_applied_confirmation_requires_a_new_WAL_read", func(t *testing.T) {
		key := key("user:applied-unconfirmed")
		defer wal.reject.Store(false)
		got, err := first.Apply(t.Context(), key, desired, checked, func(context.Context) (string, error) {
			wal.reject.Store(true)
			return desired, nil
		})
		if got != (Revision{}) || !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("unconfirmed application returned a proof: %+v, %v", got, err)
		}
		readClosed(t, key, ErrProjectionUnavailable)
		wal.reject.Store(false)
		if got, err := reader.ReadApplied(t.Context(), key); err != nil || got != (Revision{Number: 1, Digest: desired}) {
			t.Fatalf("fresh confirmation did not recover the settled application: %+v, %v", got, err)
		}
	})

	t.Run("ambiguous_outcomes_and_old_approval_cannot_settle", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			reconcile func(context.Context) (string, error)
		}{
			{"unknown", func(context.Context) (string, error) { return "", errors.New("native response lost") }},
			{"mismatch", callback(initial)},
			{"old-approval", func(context.Context) (string, error) { wal.generation.Add(1); return desired, nil }},
		} {
			key := key("user:" + tc.name)
			apply(t, first, key, initial, 1)
			got, err := first.Apply(t.Context(), key, desired, checked, tc.reconcile)
			if got != (Revision{}) || err != ErrProjectionUnavailable {
				t.Fatalf("%s application surfaced an uncertain outcome: %+v, %v", tc.name, got, err)
			}
			wal.generation.Add(1)
			readClosed(t, key, ErrProjectionPending)
			assertPending(t, openWriter(t), key)
		}
	})

	t.Run("known_settlements_require_a_newer_revision", func(t *testing.T) {
		key := key("service_account:closed")
		apply(t, first, key, initial, 1)
		for _, outcome := range []error{ErrProjectionUnchanged, ErrProjectionSettledWithoutProof} {
			ctx, cancel := context.WithCancel(t.Context())
			got, err := second.Apply(ctx, key, desired, checked, func(context.Context) (string, error) {
				cancel()
				return "", outcome
			})
			cancel()
			if got != (Revision{}) || err != outcome {
				t.Fatalf("known settlement did not close its exact revision: %+v, %v", got, err)
			}
			readClosed(t, key, ErrProjectionNotReady)
		}
		apply(t, first, key, desired, 4)
		var found int
		if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM iori_vault_projection.revisions
			WHERE subject_id = $1 AND ((revision = 1 AND projection_digest = $2 AND state = 'applied')
			OR (revision IN (2,3) AND projection_digest = $3 AND state = 'disabled')
			OR (revision = 4 AND projection_digest = $3 AND state = 'applied'))`, key.SubjectID, initial, desired).Scan(&found); err != nil || found != 4 {
			t.Fatalf("expected immutable history of four revisions, got %d, %v", found, err)
		}
	})

	t.Run("the_exact_handle_can_only_settle_once", func(t *testing.T) {
		key := key("user:handle")
		id := uuid.New()
		app, err := first.ReserveProjection(t.Context(), key, desired, id)
		if err != nil {
			t.Fatal(err)
		}
		if retry, err := second.ReserveProjection(t.Context(), key, desired, id); err != nil || retry != app {
			t.Fatalf("reservation readback on another replica: %+v, %v", retry, err)
		}
		if _, err := second.ReserveProjection(t.Context(), key, initial, id); !errors.Is(err, ErrProjectionPending) {
			t.Fatal("pending digest changed")
		}
		if err := second.SettleProjection(t.Context(), key, app, uuid.New(), true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("forged application handle settled a revision: %v", err)
		}
		if err := second.SettleProjection(t.Context(), key, app, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("reservation settled without a confirmed dispatch: %v", err)
		}
		wrong := app
		wrong.Digest = initial
		if err := second.SettleProjection(t.Context(), key, wrong, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("application handle changed the digest: %v", err)
		}
		readClosed(t, key, ErrProjectionPending)
		if err := first.StartProjection(t.Context(), key, app, id); err != nil {
			t.Fatal(err)
		}
		if err := second.StartProjection(t.Context(), key, app, id); err != nil {
			t.Fatalf("lost dispatch acknowledgement: %v", err)
		}
		wal.generation.Add(1)
		if err := second.SettleProjection(t.Context(), key, app, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatal("changed WAL writer approved an earlier attempt")
		}
		wal.generation.Add(^uint64(0))
		if err := first.SettleProjection(t.Context(), key, app, id, false); err != nil {
			t.Fatal(err)
		}
		if err := second.SettleProjection(t.Context(), key, app, id, false); err != nil {
			t.Fatalf("lost settlement acknowledgement: %v", err)
		}
		if err := second.SettleProjection(t.Context(), key, app, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatal("disabled attempt changed outcome")
		}
		readClosed(t, key, ErrProjectionNotReady)
		apply(t, second, key, initial, 2)
		if err := first.SettleProjection(t.Context(), key, app, id, false); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("old settlement accepted after revision change: %v", err)
		}
		if err := first.SettleProjection(t.Context(), key, app, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("a used handle settled the projection again: %v", err)
		}
	})

	t.Run("existing_reader_requires_controller_publication", func(t *testing.T) {
		ctx := t.Context()
		key := key("user:publication")
		want := Revision{Number: 1, Digest: desired}
		apply(t, first, key, want.Digest, want.Number)
		backendPID := func(t *testing.T, ctx context.Context) int32 {
			t.Helper()
			var pid int32
			if err := reader.pool.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			return pid
		}
		originalPID := backendPID(t, ctx)
		originalPublication := *wal.readerGrants.Load()
		for _, change := range []struct{ name, grant, revoke string }{
			{"direct_table_access", "GRANT SELECT ON iori_vault_projection.revisions TO iori_vault_projection_proof",
				"REVOKE SELECT ON iori_vault_projection.revisions FROM iori_vault_projection_proof"},
			{"settable_writer_role", "GRANT iori_vault_projection_runtime TO iori_vault_projection_proof WITH INHERIT FALSE, SET TRUE",
				"REVOKE iori_vault_projection_runtime FROM iori_vault_projection_proof"},
		} {
			t.Run(change.name, func(t *testing.T) {
				execJournalSQL(t, admin, change.grant)
				t.Cleanup(func() {
					if _, err := admin.Exec(ctx, change.revoke); err != nil {
						t.Fatal(err)
					}
					databaseOID, loginOID, err := wal.publishReaderGrants(ctx, observer)
					if err != nil || databaseOID != originalPublication.databaseOID || loginOID != originalPublication.loginOID {
						t.Fatalf("restored reader contract was not published: %d, %d, %v", databaseOID, loginOID, err)
					}
					if got, err := reader.ReadApplied(ctx, key); err != nil || got != want {
						t.Fatalf("existing reader did not recover after publication: %+v, %v", got, err)
					}
					if got, err := reader.ReadAppliedWithoutLocalFlush(ctx, key); err != nil || got != want {
						t.Fatalf("reader without local flush did not recover after publication: %+v, %v", got, err)
					}
					if backendPID(t, ctx) != originalPID {
						t.Fatal("reader replaced the PostgreSQL session during contract drift")
					}
				})
				if databaseOID, loginOID, err := wal.publishReaderGrants(t.Context(), observer); err == nil || databaseOID != 0 || loginOID != 0 {
					t.Fatalf("observer published an unsafe projection ACL: %d, %d, %v", databaseOID, loginOID, err)
				}
				readClosed(t, key, ErrProjectionUnavailable)
				if got, err := reader.ReadAppliedWithoutLocalFlush(t.Context(), key); got != (Revision{}) || !errors.Is(err, ErrProjectionUnavailable) {
					t.Fatalf("reader without local flush returned proof without publication: %+v, %v", got, err)
				}
				reopened, err := OpenPostgresReader(t.Context(), readerConfig, wal)
				if err != nil {
					t.Fatalf("reader inspected the projection ACL during connection setup: %v", err)
				}
				defer reopened.Close()
				if got, err := reopened.ReadApplied(t.Context(), key); got != (Revision{}) || !errors.Is(err, ErrProjectionUnavailable) {
					t.Fatalf("new reader returned proof without publication: %+v, %v", got, err)
				}
			})
		}
	})

	t.Run("dedicated_roles_and_logged_history", func(t *testing.T) {
		for _, pool := range []*pgxpool.Pool{first.pool, reader.pool} {
			if _, err := pool.Exec(t.Context(), "SELECT attempt_id FROM iori_vault_projection.revisions"); err == nil {
				t.Fatal("runtime accessed another application's handle")
			}
		}
		if bad, err := OpenPostgresReader(t.Context(), readerConfig, struct{ store.WALAuthority }{wal}); err == nil {
			bad.Close()
			t.Fatal("reader accepted an unscoped WAL authority")
		}
		if bad, err := OpenPostgresReader(t.Context(), writerConfig, wal); err == nil {
			bad.Close()
			t.Fatal("the proof service admitted the writer credential")
		}
		execJournalSQL(t, admin, "ALTER TABLE iori_vault_projection.revisions SET UNLOGGED")
		key := key("user:unlogged")
		if _, err := first.Apply(t.Context(), key, desired, checked, callback(desired)); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatal("connection already in the pool accepted an unlogged journal")
		}
		if databaseOID, loginOID, err := wal.publishReaderGrants(t.Context(), observer); err == nil || databaseOID != 0 || loginOID != 0 {
			t.Fatalf("observer published an unlogged journal: %d, %d, %v", databaseOID, loginOID, err)
		}
		readClosed(t, key, ErrProjectionUnavailable)
	})
}

type afterStartJournal struct {
	ApplicationJournal
	unused reservationCancellations
	after  func()
}

func (j *afterStartJournal) Apply(ctx context.Context, key ProjectionKey, digest string, check func(context.Context) bool, mutate func(context.Context) (string, error)) (Revision, error) {
	return j.unused.applyReserved(ctx, j, key, digest, check, mutate)
}

func (j *afterStartJournal) StartProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID) error {
	if err := j.ApplicationJournal.StartProjection(ctx, key, revision, id); err != nil {
		return err
	}
	j.after()
	return nil
}

type unconfirmedStartJournal struct {
	ApplicationJournal
	wal *journalTestWAL
}

func (j *unconfirmedStartJournal) StartProjection(ctx context.Context, key ProjectionKey, revision Revision, id uuid.UUID) error {
	j.wal.reject.Store(true)
	return j.ApplicationJournal.StartProjection(ctx, key, revision, id)
}

type journalTestWAL struct {
	generation           atomic.Uint64
	advanceOnConfirm     atomic.Bool
	losePrimaryOnConfirm atomic.Bool
	unavailable          atomic.Bool
	confirmations        atomic.Uint64
	reject               atomic.Bool
	readerGrants         atomic.Pointer[journalReaderGrants]
}

type journalReaderGrants struct {
	databaseOID, loginOID uint32
}

func (w *journalTestWAL) publishReaderGrants(ctx context.Context, observer store.QueryRower) (uint32, uint32, error) {
	databaseOID, loginOID, err := store.ObserveProjectionReaderGrants(ctx, observer)
	if err != nil {
		w.readerGrants.Store(nil)
	} else {
		w.readerGrants.Store(&journalReaderGrants{databaseOID: databaseOID, loginOID: loginOID})
	}
	return databaseOID, loginOID, err
}

func (w *journalTestWAL) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	if contract != store.ContractProjectionReader {
		return nil
	}
	return journalReaderWAL{wal: w, grants: journalReaderGrants{databaseOID: databaseOID, loginOID: loginOID}}
}

type journalReaderWAL struct {
	wal    *journalTestWAL
	grants journalReaderGrants
}

func (w journalReaderWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if published := w.wal.readerGrants.Load(); published == nil || *published != w.grants {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	return w.wal.Open(ctx, primary)
}

func (w journalReaderWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if published := w.wal.readerGrants.Load(); published == nil || *published != w.grants {
		return store.ErrWALAuthorityUnavailable
	}
	return w.wal.Confirm(ctx, approval, boundary)
}

func (w *journalTestWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if w.unavailable.Load() {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected PostgreSQL fixture")
	}
	return store.WALApproval{Generation: w.generation.Load(), Primary: primary, Standby: "projection-journal-test"}, nil
}

func (w *journalTestWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if w.losePrimaryOnConfirm.Swap(false) {
		w.unavailable.Store(true)
		w.generation.Add(1)
	}
	if w.advanceOnConfirm.Swap(false) {
		w.generation.Add(1)
	}
	if w.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" || approval.Generation != w.generation.Load() {
		return errors.New("test WAL confirmation unavailable")
	}
	w.confirmations.Add(1)
	return nil
}

func journalTestDigest(nibble string) string { return "sha256:" + strings.Repeat(nibble, 64) }

func TestPostgresHumanProjectionWakeup(t *testing.T) {
	admin, _, writer, _ := projectionJournalFixture(t)
	journal, err := OpenPostgresJournal(t.Context(), writer, &journalTestWAL{})
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	ctx, cancel := context.WithCancel(t.Context())
	wakeups := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- journal.WatchHumanWakeups(ctx, wakeups) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("listen did not stop with context: %v", err)
		}
	}()
	requireWakeup := func() {
		t.Helper()
		select {
		case <-wakeups:
		case <-time.After(time.Second):
			t.Fatal("ACL controller received no reconcile hint")
		}
	}
	requireWakeup() // The initial pass after LISTEN also covers reconnects.
	execJournalSQL(t, admin, `SELECT pg_catalog.pg_notify($1, 'ignored')`, store.VaultHumanProjectionWakeupChannel)
	select {
	case <-wakeups:
		t.Fatal("unexpected notification payload woke the controller")
	case <-time.After(100 * time.Millisecond):
	}
	execJournalSQL(t, admin, `SELECT pg_catalog.pg_notify($1, '')`, store.VaultHumanProjectionWakeupChannel)
	requireWakeup()
}

func projectionJournalFixture(t *testing.T) (admin, observer *pgxpool.Pool, writer, reader *pgxpool.Config) {
	t.Helper()
	const database = "iori_d5_projection_test"
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	parse := func(role, database string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, role, database))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	open := func(config *pgxpool.Config) *pgxpool.Pool {
		t.Helper()
		pool, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := open(parse("iori_dl01_admin", "postgres"))
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	for _, query := range []string{
		"CREATE ROLE iori_vault_projection_runtime NOLOGIN",
		"CREATE ROLE iori_vault_projection_reader NOLOGIN",
		"CREATE ROLE iori_vault_projection_reconcile LOGIN IN ROLE iori_vault_projection_runtime",
		"CREATE ROLE iori_vault_projection_other LOGIN IN ROLE iori_vault_projection_runtime",
		"CREATE ROLE iori_vault_projection_proof LOGIN IN ROLE iori_vault_projection_reader",
		"CREATE ROLE iori_wal_observer LOGIN NOINHERIT",
		"CREATE DATABASE " + database,
	} {
		execJournalSQL(t, cluster, query)
	}
	testpostgres.CleanupRoles(t, cluster, database,
		[]string{"iori_vault_projection_reconcile", "iori_vault_projection_other", "iori_vault_projection_proof", "iori_wal_observer"},
		[]string{"iori_vault_projection_runtime", "iori_vault_projection_reader"})
	admin = open(parse("iori_dl01_admin", database))
	migration, err := os.ReadFile("../../deploy/postgresql/20261207030000_vault_projection_journal.sql")
	if err != nil {
		t.Fatal(err)
	}
	execJournalSQL(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
	execJournalSQL(t, admin, string(migration), pgx.QueryExecModeSimpleProtocol)
	execJournalSQL(t, admin, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system()
		TO iori_vault_projection_runtime, iori_vault_projection_reader`)
	observer = open(parse("iori_wal_observer", database))
	var restricted bool
	if err := observer.QueryRow(t.Context(), `SELECT session_user = 'iori_wal_observer'
		AND NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND NOT pg_catalog.has_table_privilege(session_user, history.oid, 'SELECT')
		FROM pg_catalog.pg_namespace AS schema
		JOIN pg_catalog.pg_class AS history ON history.relnamespace = schema.oid AND history.relname = 'revisions'
		WHERE schema.nspname = 'iori_vault_projection'`).Scan(&restricted); err != nil || !restricted {
		t.Fatalf("WAL observer fixture must have no projection schema or table access: %v", err)
	}
	writer = parse("iori_vault_projection_reconcile", database)
	reader = parse("iori_vault_projection_proof", database)
	reader.MaxConns = 1
	return admin, observer, writer, reader
}

func execJournalSQL(t *testing.T, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}
