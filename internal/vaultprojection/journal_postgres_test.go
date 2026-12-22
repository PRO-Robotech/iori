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
	callback := func(digest string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return digest, nil }
	}
	apply := func(t *testing.T, journal *PostgresJournal, key ProjectionKey, digest string, expected int64) {
		t.Helper()
		got, err := journal.Apply(t.Context(), key, digest, callback(digest))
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
		got, err := journal.Apply(t.Context(), key, desired, func(context.Context) (string, error) {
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
			revision, err := first.Apply(t.Context(), key, desired, func(context.Context) (string, error) {
				entered <- wal.confirmations.Load()
				<-release
				return desired, nil
			})
			completed <- result{revision, err}
		}()
		select {
		case confirmations := <-entered:
			if confirmations != before+1 {
				t.Fatal("callback started without confirmation of its pending revision")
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
		got, err := first.Apply(t.Context(), key, initial, func(context.Context) (string, error) {
			t.Fatal("unconfirmed pending revision authorized a native mutation")
			return "", nil
		})
		if got != (Revision{}) || !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("unconfirmed application returned a result: %+v, %v", got, err)
		}
		readClosed(t, key, ErrProjectionUnavailable)
		wal.reject.Store(false)
		assertPending(t, second, key)
		readClosed(t, key, ErrProjectionPending)
	})

	t.Run("lost_applied_confirmation_requires_a_new_WAL_read", func(t *testing.T) {
		key := key("user:applied-unconfirmed")
		defer wal.reject.Store(false)
		got, err := first.Apply(t.Context(), key, desired, func(context.Context) (string, error) {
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
			got, err := first.Apply(t.Context(), key, desired, tc.reconcile)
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
			got, err := second.Apply(ctx, key, desired, func(context.Context) (string, error) {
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
		wrong := app
		wrong.Digest = initial
		if err := second.SettleProjection(t.Context(), key, wrong, id, true); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("application handle changed the digest: %v", err)
		}
		readClosed(t, key, ErrProjectionPending)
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
		if _, err := first.Apply(t.Context(), key, desired, callback(desired)); !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatal("connection already in the pool accepted an unlogged journal")
		}
		if databaseOID, loginOID, err := wal.publishReaderGrants(t.Context(), observer); err == nil || databaseOID != 0 || loginOID != 0 {
			t.Fatalf("observer published an unlogged journal: %d, %d, %v", databaseOID, loginOID, err)
		}
		readClosed(t, key, ErrProjectionUnavailable)
	})
}

type journalTestWAL struct {
	generation    atomic.Uint64
	confirmations atomic.Uint64
	reject        atomic.Bool
	readerGrants  atomic.Pointer[journalReaderGrants]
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
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected PostgreSQL fixture")
	}
	return store.WALApproval{Generation: w.generation.Load(), Primary: primary, Standby: "projection-journal-test"}, nil
}

func (w *journalTestWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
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
		"CREATE ROLE iori_vault_projection_proof LOGIN IN ROLE iori_vault_projection_reader",
		"CREATE ROLE iori_wal_observer LOGIN NOINHERIT",
		"CREATE DATABASE " + database,
	} {
		execJournalSQL(t, cluster, query)
	}
	testpostgres.CleanupRoles(t, cluster, database,
		[]string{"iori_vault_projection_reconcile", "iori_vault_projection_proof", "iori_wal_observer"},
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
