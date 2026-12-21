// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestPostgresWorkloadFenceJournal(t *testing.T) {
	ctx := t.Context()
	config := journalTestConfig(t)
	authority := new(journalTestWAL)
	open := func() *PostgresStore {
		t.Helper()
		journal, err := OpenPostgresStore(ctx, config, authority)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(journal.Close)
		return journal
	}
	checkConfig := testpostgres.TraceAdmission(t, config)
	first, second := open(), open()
	checkConfig()
	fence := Fence{
		Key: Key{InstallationID: "installation", OwnerID: "owner", TargetID: "target-a", Address: store.Address{
			AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
		}},
		Pair:   Pair{Generation: 1, Revision: 0, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		Object: Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: "deployment-a", UID: "deployment-a-uid"},
		Epoch:  1, Sequence: 1, State: Closing, Gate: "gate-a", ControllerIdentity: "controller",
	}
	if snapshot, err := first.Read(ctx, fence.Key, "missing"); err != nil || snapshot.Fence != nil || snapshot.ReadAt.IsZero() || authority.confirmed.Load() != 1 {
		t.Fatalf("absent read should confirm WAL: %+v, %v", snapshot, err)
	}
	requireCAS := func(journal *PostgresStore, target Fence, command *Command) Snapshot {
		t.Helper()
		snapshot, err := journal.CompareAndSwap(ctx, target.Sequence-1, target, command)
		if err != nil || snapshot.Fence == nil || snapshot.Fence.Sequence != target.Sequence || snapshot.ReadAt.IsZero() {
			t.Fatalf("CAS at %d: %+v, %v", target.Sequence, snapshot, err)
		}
		return snapshot
	}
	advance := func(target Fence) Fence {
		requireCAS(first, target, nil)
		for _, state := range []FenceState{Installed, Opening, Open} {
			target.Sequence++
			target.State = state
			if state == Installed {
				target.InstalledAt = time.Now().UTC()
			}
			if state == Opening {
				target.BarrierExpiresAt = time.Now().UTC().Add(time.Minute)
				target.BarrierDigest = target.Pair.TargetsDigest
				target.BaseAdmission = &BaseAdmission{Key: target.Key, Pair: target.Pair, ControllerIdentity: target.ControllerIdentity}
			}
			requireCAS(first, target, nil)
		}
		return target
	}
	aliased := fence
	aliased.Key.TargetID = "alias"
	fence = advance(fence)
	if _, err := second.CompareAndSwap(ctx, 0, aliased, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("second target for one physical deployment: %v", err)
	}
	other := aliased
	other.Key.TargetID, other.Object.Name, other.Object.UID = "target-b", "deployment-b", "deployment-b-uid"
	other = advance(other)

	reserve := func(target Fence) Fence {
		target.Sequence++
		target.Pending = &Command{ID: "same-command-id", ControllerIdentity: "controller", Pair: target.Pair,
			IntentDigest: "sha256:" + strings.Repeat("b", 64), State: Reserved,
			Patch: Patch{Before: ObjectState{Object: target.Object, ResourceVersion: "42", Gate: target.Gate, Command: "none"},
				Gate: target.Gate, Command: "same-command-id", Workload: &WorkloadChange{Replicas: 1,
					Template: json.RawMessage(`{"z":1e2,"a":"<text>"}`)}}}
		return target
	}
	fence, other = reserve(fence), reserve(other)
	start := make(chan struct{})
	type attempt struct {
		fence Fence
		err   error
	}
	attempts := make(chan attempt, 2)
	for _, target := range []Fence{fence, other} {
		go func() {
			<-start
			_, err := second.CompareAndSwap(ctx, target.Sequence-1, target, target.Pending)
			attempts <- attempt{target, err}
		}()
	}
	close(start)
	winner, loser := <-attempts, <-attempts
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrConflict) {
		t.Fatalf("exactly one unresolved owner command required: %v, %v", winner.err, loser.err)
	}
	pending := winner.fence.Pending
	previous, err := first.Read(ctx, winner.fence.Key, pending.ID)
	if err != nil || previous.Command == nil || !bytes.Equal(previous.Command.Patch.Workload.Template, pending.Patch.Workload.Template) {
		t.Fatalf("restored patch differs from the reservation: %+v, %v", previous, err)
	}
	if _, err := first.CompareAndSwap(ctx, winner.fence.Sequence-1, winner.fence, pending); !errors.Is(err, ErrStale) {
		t.Fatalf("reservation replay: %v", err)
	}
	changedUID := winner.fence
	changedUID.Sequence++
	changedUID.Object.UID = "recreated-object-uid"
	if _, err := second.CompareAndSwap(ctx, changedUID.Sequence-1, changedUID, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("replacement UID admitted: %v", err)
	}

	changedBinding := winner.fence
	changedBinding.Sequence++
	changedBinding.Pair.Revision++
	changedBinding.Pair.TargetsDigest = "sha256:" + strings.Repeat("d", 64)
	if _, err := second.CompareAndSwap(ctx, changedBinding.Sequence-1, changedBinding, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("updated inventory in the same assignment generation: %v", err)
	}
	changedBinding.Pair.TargetsDigest = winner.fence.Pair.TargetsDigest
	changedBinding.ControllerIdentity = "another-controller"
	if _, err := second.CompareAndSwap(ctx, changedBinding.Sequence-1, changedBinding, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("updated controller in the same assignment generation: %v", err)
	}

	finalFence := winner.fence
	finalFence.Sequence++
	finalFence.Pending = nil
	// Exercise the PostgreSQL constraint independently of Go validation. A
	// runtime transaction must not clear the pending bit with an empty event.
	tx, err := first.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if ok, err := advanceJournal(ctx, tx, finalFence.Sequence-1, finalFence, nil); err != nil || !ok {
		t.Fatalf("stage invalid trial transition: %v", err)
	}
	var rejected *pgconn.PgError
	if err := tx.Commit(ctx); !errors.As(err, &rejected) || rejected.Code != "23514" {
		t.Fatalf("PostgreSQL allowed a command to vanish without evidence: %v", err)
	}
	command := *pending
	command.State = Committed
	command.Outcome = &ObjectState{Object: finalFence.Object, ResourceVersion: "43", Gate: finalFence.Gate, Command: command.ID}
	stale := command
	stale.Outcome = &command.Patch.Before
	if _, err := second.CompareAndSwap(ctx, finalFence.Sequence-1, finalFence, &stale); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale object observation resolved a command: %v", err)
	}
	changed := command
	changed.IntentDigest = "sha256:" + strings.Repeat("c", 64)
	if _, err := second.CompareAndSwap(ctx, finalFence.Sequence-1, finalFence, &changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed evidence accepted: %v", err)
	}

	authority.reject.Store(true)
	if snapshot, err := first.CompareAndSwap(ctx, finalFence.Sequence-1, finalFence, &command); !errors.Is(err, ErrUnavailable) || snapshot.Fence != nil {
		t.Fatalf("write exposed before WAL confirmation: %+v, %v", snapshot, err)
	}
	if snapshot, err := second.Read(ctx, finalFence.Key, command.ID); !errors.Is(err, ErrUnavailable) || snapshot.Command != nil {
		t.Fatalf("read exposed before WAL confirmation: %+v, %v", snapshot, err)
	}
	if _, err := second.CompareAndSwap(ctx, finalFence.Sequence-1, finalFence, &command); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("compare loss exposed before WAL confirmation: %v", err)
	}
	authority.reject.Store(false)
	recovered, err := second.Read(ctx, finalFence.Key, command.ID)
	if err != nil || recovered.Fence == nil || recovered.Fence.Pending != nil || recovered.Command == nil || !sameJournalCommand(recovered.Command, &command) {
		t.Fatalf("durable outcome after lost acknowledgement: %+v, %v", recovered, err)
	}
	requireCAS(second, loser.fence, loser.fence.Pending)
	closing := loser.fence
	closing.Sequence++
	closing.Epoch++
	closing.State = Closing
	closing.BaseAdmission = nil
	closing.Pair.Generation++
	closing.Pair.TargetsDigest = "sha256:" + strings.Repeat("e", 64)
	closing.ControllerIdentity = "next-controller"
	requireCAS(second, closing, nil)
	stopped := *closing.Pending
	closing.Sequence++
	closing.State, closing.Gate, closing.Pending = Installed, "closed-gate", nil
	stopped.State = Stopped
	stopped.Outcome = &ObjectState{Object: closing.Object, ResourceVersion: "43", Gate: closing.Gate, Command: stopped.Patch.Before.Command}
	if snapshot := requireCAS(second, closing, &stopped); !sameJournalCommand(snapshot.Command, &stopped) {
		t.Fatalf("closing must preserve its old generation outcome: %+v", snapshot)
	}
	for _, statement := range []string{
		`UPDATE iori_workload_fence.heads SET object_uid = 'replacement'`,
		`UPDATE iori_workload_fence.events SET command = NULL`,
		`DELETE FROM iori_workload_fence.events`,
		`TRUNCATE iori_workload_fence.events`,
	} {
		var denied *pgconn.PgError
		if _, err := first.pool.Exec(ctx, statement); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Errorf("runtime could mutate immutable journal evidence with %q: %v", statement, err)
		}
	}
	foreign := finalFence.Key
	foreign.OwnerID = "foreign-owner"
	if snapshot, err := first.Read(ctx, foreign, command.ID); err != nil || snapshot.Command != nil || snapshot.Fence != nil {
		t.Fatalf("cross-owner evidence read: %+v, %v", snapshot, err)
	}
}

func TestPostgresWorkloadFenceAdmission(t *testing.T) {
	config, owner := journalTestConfigWithOwner(t)
	authority := new(journalTestWAL)
	for _, scenario := range []struct {
		name    string
		breakDB string
		repair  string
	}{
		{
			name:    "missing_head_insert",
			breakDB: `REVOKE INSERT ON iori_workload_fence.heads FROM iori_workload_fence_runtime`,
			repair:  `GRANT INSERT ON iori_workload_fence.heads TO iori_workload_fence_runtime`,
		},
		{
			name:    "missing_head_update_column",
			breakDB: `REVOKE UPDATE (pending) ON iori_workload_fence.heads FROM iori_workload_fence_runtime`,
			repair:  `GRANT UPDATE (pending) ON iori_workload_fence.heads TO iori_workload_fence_runtime`,
		},
		{
			name:    "missing_event_insert_column",
			breakDB: `REVOKE INSERT (command) ON iori_workload_fence.events FROM iori_workload_fence_runtime`,
			repair:  `GRANT INSERT (command) ON iori_workload_fence.events TO iori_workload_fence_runtime`,
		},
		{
			name:    "disabled_evidence_trigger",
			breakDB: `ALTER TABLE iori_workload_fence.heads DISABLE TRIGGER require_next_head`,
			repair:  `ALTER TABLE iori_workload_fence.heads ENABLE ALWAYS TRIGGER require_next_head`,
		},
		{
			name: "wrong_pending_index",
			breakDB: `DROP INDEX iori_workload_fence.heads_pending_owner_idx;
				CREATE UNIQUE INDEX heads_pending_owner_idx ON iori_workload_fence.heads (owner_id) WHERE pending`,
			repair: `DROP INDEX iori_workload_fence.heads_pending_owner_idx;
				CREATE UNIQUE INDEX heads_pending_owner_idx ON iori_workload_fence.heads
				(installation_id, account_id, project_id, application_id, environment_id, owner_id) WHERE pending`,
		},
		{
			name:    "missing_head_event_reference",
			breakDB: `ALTER TABLE iori_workload_fence.heads DROP CONSTRAINT heads_selected_event_fk`,
			repair: `ALTER TABLE iori_workload_fence.heads ADD CONSTRAINT heads_selected_event_fk
				FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending)
				REFERENCES iori_workload_fence.events
					(installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending)
				DEFERRABLE INITIALLY DEFERRED`,
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := owner.Exec(t.Context(), scenario.breakDB, pgx.QueryExecModeSimpleProtocol); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(context.Background(), scenario.repair, pgx.QueryExecModeSimpleProtocol); err != nil {
					t.Fatal(err)
				}
				journal, err := OpenPostgresStore(context.Background(), config, authority)
				if err != nil {
					t.Fatalf("restored schema did not admit the login: %v", err)
				}
				journal.Close()
			})
			journal, err := OpenPostgresStore(t.Context(), config, authority)
			if journal != nil {
				journal.Close()
				t.Fatal("misinstalled journal admitted a runtime connection")
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("misinstalled journal returned %v", err)
			}
		})
	}
}

func TestPostgresWorkloadFenceStartupRedactsConnectionError(t *testing.T) {
	config, err := pgxpool.ParseConfig("host=127.0.0.1 user=iori_test dbname=iori_test sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cause := &pgconn.PgError{Code: "28P01", Message: "synthetic database connection detail"}
	config.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return cause }

	journal, err := OpenPostgresStore(t.Context(), config, new(journalTestWAL))
	if journal != nil {
		journal.Close()
		t.Fatal("workload journal opened after a connection failure")
	}
	var pgErr *pgconn.PgError
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, cause) || !errors.As(err, &pgErr) || pgErr != cause {
		t.Fatal("workload journal startup error lost the availability status or PostgreSQL cause")
	}
	var stderr strings.Builder
	fmt.Fprintln(&stderr, err)
	if stderr.String() != "workload effect evidence unavailable: connect to journal primary\n" {
		t.Fatal("workload journal startup error did not print the fixed diagnostic")
	}
}

func TestPostgresWorkloadFenceReader(t *testing.T) {
	ctx := t.Context()
	writerConfig, owner := journalTestConfigWithOwner(t)
	authority := new(journalTestWAL)
	writer, err := OpenPostgresStore(ctx, writerConfig, authority)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if reader, err := OpenPostgresReader(ctx, writerConfig, authority); !errors.Is(err, ErrUnavailable) {
		if reader != nil {
			reader.Close()
		}
		t.Fatalf("reader admitted the writer credential: %v", err)
	}
	testpostgres.LockLogin(t, owner.Config(), "iori_workload_fence_reader")
	const setup = `CREATE ROLE iori_workload_fence_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;
		CREATE ROLE iori_fence_journal_observer LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;
		GRANT USAGE ON SCHEMA iori_workload_fence TO iori_workload_fence_reader;
		GRANT SELECT ON iori_workload_fence.heads, iori_workload_fence.events TO iori_workload_fence_reader;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_fence_reader;`
	if _, err := owner.Exec(ctx, setup, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := owner.Exec(context.Background(), `DROP OWNED BY iori_workload_fence_reader;
			DROP ROLE iori_workload_fence_reader, iori_fence_journal_observer`, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Error(err)
		}
	})
	observerConfig := writerConfig.Copy()
	observerConfig.ConnConfig.User = "iori_fence_journal_observer"
	observer, err := pgx.ConnectConfig(ctx, observerConfig.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observer.Close(context.Background()) })
	var noJournalAccess bool
	if err := observer.QueryRow(ctx, `SELECT NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS relation
			WHERE relation.relnamespace = schema.oid AND relation.relname IN ('heads', 'events')
				AND pg_catalog.has_table_privilege(session_user, relation.oid, 'SELECT'))
		FROM pg_catalog.pg_namespace AS schema WHERE schema.nspname = 'iori_workload_fence'`).Scan(&noJournalAccess); err != nil || !noJournalAccess {
		t.Fatalf("observer has journal access or fixture check failed: %v", err)
	}
	publishObservation := func(ctx context.Context) (uint32, uint32, error) {
		databaseOID, loginOID, err := store.ObserveFenceReaderGrants(ctx, observer)
		if err != nil {
			authority.readerGrants.Store(nil)
		} else {
			authority.readerGrants.Store(&journalTestReaderGrants{databaseOID: databaseOID, loginOID: loginOID})
		}
		return databaseOID, loginOID, err
	}
	readerConfig := writerConfig.Copy()
	readerConfig.MaxConns = 1
	readerConfig.ConnConfig.User = "iori_workload_fence_reader"
	fence := Fence{Key: Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}}, Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		Object: Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"},
		Epoch:  1, Sequence: 1, State: Closing, Gate: "gate", LastCommand: emptyCommand, ControllerIdentity: "controller"}
	reader, err := OpenPostgresReader(ctx, readerConfig, authority)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	backendPID := func(t *testing.T, ctx context.Context) int32 {
		t.Helper()
		var pid int32
		if err := reader.pool.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	originalPID := backendPID(t, ctx)
	requireUnavailable := func(t *testing.T) {
		t.Helper()
		if got, err := reader.Read(t.Context(), fence.Key, ""); !errors.Is(err, ErrUnavailable) || got != (Snapshot{}) {
			t.Fatalf("reader released evidence without the observer's WAL approval: %+v, %v", got, err)
		}
		if got, err := reader.LatestCommitted(t.Context(), fence.Key, fence.Sequence); !errors.Is(err, ErrUnavailable) || got != nil {
			t.Fatalf("reader released a command result without the observer's WAL approval: %+v, %v", got, err)
		}
	}
	requireUnavailable(t)
	databaseOID, loginOID, err := publishObservation(ctx)
	if err != nil || databaseOID == 0 || loginOID == 0 {
		t.Fatalf("restricted observer could not approve the installed journal: %d, %d, %v", databaseOID, loginOID, err)
	}
	if got, err := reader.Read(ctx, fence.Key, ""); err != nil || got.Fence != nil || got.ReadAt.IsZero() || authority.confirmed.Load() != 1 {
		t.Fatalf("missing fence did not confirm WAL: %+v, %v", got, err)
	}
	if _, err := writer.CompareAndSwap(ctx, 0, fence, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Read(ctx, fence.Key, ""); err != nil || got.Fence == nil || got.Fence.Sequence != fence.Sequence || authority.confirmed.Load() != 3 {
		t.Fatalf("existing fence did not confirm WAL: %+v, %v", got, err)
	}
	authority.reject.Store(true)
	requireUnavailable(t)
	authority.reject.Store(false)
	conn, err := pgx.ConnectConfig(ctx, readerConfig.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	for _, query := range []string{
		`INSERT INTO iori_workload_fence.heads DEFAULT VALUES`,
		`INSERT INTO iori_workload_fence.events DEFAULT VALUES`,
		`UPDATE iori_workload_fence.heads SET pending = false`,
		`UPDATE iori_workload_fence.events SET command = NULL`,
	} {
		var denied *pgconn.PgError
		if _, err := conn.Exec(ctx, query); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("reader SQL did not fail for insufficient privilege: %s: %v", query, err)
		}
	}
	for _, scenario := range []struct{ name, drift, restore string }{
		{"missing SELECT", `REVOKE SELECT ON iori_workload_fence.events FROM iori_workload_fence_reader`,
			`GRANT SELECT ON iori_workload_fence.events TO iori_workload_fence_reader`},
		{"unexpected column INSERT", `GRANT INSERT (command) ON iori_workload_fence.events TO iori_workload_fence_reader`,
			`REVOKE INSERT (command) ON iori_workload_fence.events FROM iori_workload_fence_reader`},
		{"settable writer role", `GRANT iori_workload_fence_runtime TO iori_workload_fence_reader WITH INHERIT FALSE, SET TRUE`,
			`REVOKE iori_workload_fence_runtime FROM iori_workload_fence_reader`},
		{"missing unique index", `DROP INDEX iori_workload_fence.heads_pending_owner_idx`,
			`CREATE UNIQUE INDEX heads_pending_owner_idx ON iori_workload_fence.heads
				(installation_id, account_id, project_id, application_id, environment_id, owner_id) WHERE pending`},
		{"disabled evidence trigger", `ALTER TABLE iori_workload_fence.heads DISABLE TRIGGER require_next_head`,
			`ALTER TABLE iori_workload_fence.heads ENABLE ALWAYS TRIGGER require_next_head`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := owner.Exec(t.Context(), scenario.drift); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				restoreCtx := context.Background()
				if _, err := owner.Exec(restoreCtx, scenario.restore); err != nil {
					t.Fatal(err)
				}
				if database, login, err := publishObservation(restoreCtx); err != nil || database != databaseOID || login != loginOID {
					t.Fatalf("restored contract was not published: %d, %d, %v", database, login, err)
				}
				if got, err := reader.Read(restoreCtx, fence.Key, ""); err != nil || got.Fence == nil || got.Fence.Sequence != fence.Sequence {
					t.Fatalf("existing reader did not recover after publication: %+v, %v", got, err)
				}
				if got, err := reader.LatestCommitted(restoreCtx, fence.Key, fence.Sequence); err != nil || got != nil {
					t.Fatalf("existing reader did not recover command lookup: %+v, %v", got, err)
				}
				if backendPID(t, restoreCtx) != originalPID {
					t.Fatal("reader replaced the PostgreSQL session during contract drift")
				}
			})
			if database, login, err := publishObservation(t.Context()); err == nil || database != 0 || login != 0 {
				t.Fatalf("restricted observer approved schema or ACL drift: %d, %d, %v", database, login, err)
			}
			reopened, err := OpenPostgresReader(t.Context(), readerConfig, authority)
			if err != nil {
				t.Fatalf("serving login inspected schema or ACL drift during connection setup: %v", err)
			}
			reopened.Close()
			requireUnavailable(t)
		})
	}
}

type journalTestWAL struct {
	confirmed    atomic.Uint32
	reject       atomic.Bool
	readerGrants atomic.Pointer[journalTestReaderGrants]
}

type journalTestReaderGrants struct {
	databaseOID, loginOID uint32
}

type journalTestScopedWAL struct {
	*journalTestWAL
	grants journalTestReaderGrants
}

func (wal *journalTestWAL) ForDatabaseContract(contract store.DatabaseContract, databaseOID, loginOID uint32) store.WALAuthority {
	if contract != store.ContractFenceReader || databaseOID == 0 || loginOID == 0 {
		return nil
	}
	return journalTestScopedWAL{journalTestWAL: wal, grants: journalTestReaderGrants{databaseOID: databaseOID, loginOID: loginOID}}
}

func (wal journalTestScopedWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if published := wal.readerGrants.Load(); published == nil || *published != wal.grants {
		return store.WALApproval{}, store.ErrWALAuthorityUnavailable
	}
	return wal.journalTestWAL.Open(ctx, primary)
}

func (wal journalTestScopedWAL) Confirm(ctx context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if published := wal.readerGrants.Load(); published == nil || *published != wal.grants {
		return store.ErrWALAuthorityUnavailable
	}
	return wal.journalTestWAL.Confirm(ctx, approval, boundary)
}

func TestPostgresWorkloadFenceOpeningExpiresInsideJournal(t *testing.T) {
	ctx := t.Context()
	config := journalTestConfig(t)
	journal, err := OpenPostgresStore(ctx, config, new(journalTestWAL))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	fence := Fence{Key: Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}}, Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		Object: Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"},
		Epoch:  1, State: Closing, Gate: "gate", ControllerIdentity: "controller"}
	put := func() Snapshot {
		t.Helper()
		fence.Sequence++
		result, err := journal.CompareAndSwap(ctx, fence.Sequence-1, fence, nil)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	closing := put()
	fence.State, fence.InstalledAt = Installed, closing.ReadAt
	installed := put()
	fence.State, fence.BarrierExpiresAt, fence.BarrierDigest = Opening, installed.ReadAt.Add(time.Second), fence.Pair.TargetsDigest
	fence.BaseAdmission = &BaseAdmission{Key: fence.Key, Pair: fence.Pair, ControllerIdentity: fence.ControllerIdentity}
	put()
	if wait := time.Until(fence.BarrierExpiresAt.Add(10 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	fence.State, fence.Sequence = Open, fence.Sequence+1
	if _, err := journal.CompareAndSwap(ctx, fence.Sequence-1, fence, nil); !errors.Is(err, ErrStale) {
		t.Fatalf("opening after signature expiry: %v", err)
	}

	// Also exercise the deferred database check with the runtime login and
	// without the process-level clock or transition validation.
	tx, err := journal.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	advanced, err := advanceJournal(ctx, tx, fence.Sequence-1, fence, nil)
	if err != nil || !advanced {
		t.Fatalf("deferred check fixture did not reach commit: %v, %v", advanced, err)
	}
	var databaseError *pgconn.PgError
	if err := tx.Commit(ctx); !errors.As(err, &databaseError) || databaseError.Code != "23514" {
		t.Fatalf("database admitted an expired proof: %v", err)
	}
	current, err := journal.Read(ctx, fence.Key, "")
	if err != nil || current.Fence == nil || current.Fence.State != Opening || current.Fence.Sequence != fence.Sequence-1 {
		t.Fatalf("expired opening changed the durable state: %+v %v", current, err)
	}
}

func TestPostgresWorkloadFenceRequiresBaseAdmission(t *testing.T) {
	ctx := t.Context()
	journal, err := OpenPostgresStore(ctx, journalTestConfig(t), new(journalTestWAL))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	fence := Fence{
		Key: Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot", Address: store.Address{
			AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
		}},
		Pair: Pair{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		Object: Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "namespace-uid",
			Name: "deployment", UID: "deployment-uid"},
		Epoch: 1, Sequence: 1, State: Closing, Gate: "gate", ControllerIdentity: "controller",
	}
	put := func(next Fence, command *Command) Snapshot {
		t.Helper()
		snapshot, err := journal.CompareAndSwap(ctx, next.Sequence-1, next, command)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	rejectInSQL := func(next Fence, command *Command) {
		t.Helper()
		tx, err := journal.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if advanced, err := advanceJournal(ctx, tx, next.Sequence-1, next, command); err != nil || !advanced {
			t.Fatalf("unexpected failure before deferred admission guard: %v, %v", advanced, err)
		}
		var rejection *pgconn.PgError
		if err := tx.Commit(ctx); !errors.As(err, &rejection) || rejection.Code != "23514" ||
			rejection.ConstraintName != "workload_fence_base_admission" {
			t.Fatalf("expected SQL to reject opening or reservation without exact base admission: %v", err)
		}
		current, err := journal.Read(ctx, next.Key, "")
		if err != nil || current.Fence == nil || current.Fence.Sequence != next.Sequence-1 {
			t.Fatalf("rejected admission changed the journal head: %+v, %v", current, err)
		}
	}

	put(fence, nil)
	fence.Sequence++
	fence.State, fence.InstalledAt = Installed, time.Now().UTC()
	put(fence, nil)
	fence.Sequence++
	fence.State, fence.BarrierExpiresAt, fence.BarrierDigest = Opening, time.Now().Add(time.Minute).UTC(), fence.Pair.TargetsDigest
	rejectInSQL(fence, nil)
	admission := BaseAdmission{Key: fence.Key, Pair: fence.Pair, ControllerIdentity: fence.ControllerIdentity,
		PolicyGeneration: 2, ActivationDigest: fence.BarrierDigest}
	wrongScope := admission
	wrongScope.Key.TargetID = "wrong-slot"
	fence.BaseAdmission = &wrongScope
	rejectInSQL(fence, nil)

	fence.BaseAdmission = &admission
	put(fence, nil)
	fence.Sequence++
	fence.State = Open
	missing := fence
	missing.BaseAdmission = nil
	rejectInSQL(missing, nil)
	put(fence, nil)
	fence.Sequence++
	command := Command{ID: "command", ControllerIdentity: fence.ControllerIdentity, Pair: fence.Pair, State: Reserved,
		Patch: Patch{Before: ObjectState{Object: fence.Object, ResourceVersion: "42", Gate: fence.Gate, Command: emptyCommand},
			Gate: fence.Gate, Command: "command", Workload: &WorkloadChange{Replicas: 1, Template: json.RawMessage(`{"spec":{}}`)}}}
	fence.Pending = &command
	missing = fence
	missing.BaseAdmission = nil
	rejectInSQL(missing, &command)
	wrongGeneration := admission
	wrongGeneration.PolicyGeneration++
	missing.BaseAdmission = &wrongGeneration
	rejectInSQL(missing, &command)
	if _, err := journal.CompareAndSwap(ctx, missing.Sequence-1, missing, &command); !errors.Is(err, ErrStale) {
		t.Fatalf("Go journal did not reject the different policy generation: %v", err)
	}
	put(fence, &command)

	fence.Sequence++
	fence.Pending = nil
	command.State = Stopped
	command.Outcome = &ObjectState{Object: fence.Object, ResourceVersion: "43", Gate: fence.Gate, Command: emptyCommand}
	legacyWriter := fence
	legacyWriter.BaseAdmission = nil
	rejectInSQL(legacyWriter, &command)
	if _, err := journal.CompareAndSwap(ctx, fence.Sequence-1, legacyWriter, &command); !errors.Is(err, ErrStale) {
		t.Fatalf("completion could erase base admission from an open gate: %v", err)
	}
	outcome := put(fence, &command)
	if !sameJournalCommand(outcome.Command, &command) || !sameBaseAdmission(outcome.Fence.BaseAdmission, &admission) {
		t.Fatalf("settlement lost its terminal outcome or base admission: %+v", outcome)
	}
	fence.Sequence++
	newCommand := Command{ID: "next-command", ControllerIdentity: fence.ControllerIdentity, Pair: fence.Pair, State: Reserved,
		Patch: Patch{Before: *command.Outcome, Gate: fence.Gate, Command: "next-command",
			Workload: &WorkloadChange{Replicas: 1, Template: json.RawMessage(`{"spec":{}}`)}}}
	fence.Pending = &newCommand
	put(fence, &newCommand)
}

func TestPostgresWorkloadFenceRequiresFreshTrustedImageAtCommit(t *testing.T) {
	ctx := t.Context()
	journal, err := OpenPostgresStore(ctx, journalTestConfig(t), new(journalTestWAL))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	f, _, _ := newTrustedDeploymentFixture(t)
	opened, err := f.owner.Execute(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	memory := *f.journal.head
	fence := Fence{Key: memory.Key, Pair: memory.Pair, Object: memory.Object, Epoch: memory.Epoch, Sequence: 1,
		State: Closing, Gate: bootstrapGate, LastCommand: emptyCommand, ControllerIdentity: memory.ControllerIdentity,
		RouteScope: memory.RouteScope}
	put := func(next Fence, command *Command) Snapshot {
		t.Helper()
		snapshot, err := journal.CompareAndSwap(ctx, next.Sequence-1, next, command)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	closing := put(fence, nil)
	fence.Sequence++
	fence.State, fence.InstalledAt = Installed, closing.ReadAt
	fence.Gate = gateMarker(fence)
	put(fence, nil)
	fence.Sequence++
	fence.State, fence.BarrierExpiresAt, fence.BarrierDigest = Opening, memory.BarrierExpiresAt, memory.BarrierDigest
	fence.TrustedAdmission = memory.TrustedAdmission
	put(fence, nil)
	fence.Sequence++
	fence.State = Open
	fence.Gate = memory.Gate
	put(fence, nil)

	fence.Sequence++
	command := opened
	command.Outcome, command.State = nil, Reserved
	fence.Pending = &command
	for _, tc := range []struct {
		name string
		edit func(*Command)
	}{
		{"missing decision", func(c *Command) { c.TrustedImage = nil }},
		{"wrong native image", func(c *Command) { c.TrustedImage.NativeImage = c.TrustedImage.DeclaredImage }},
		{"expired decision", func(c *Command) {
			c.TrustedImage.ExpiresAt = time.Now().Add(-time.Second).UTC().Truncate(time.Microsecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, edited := *command.TrustedImage, command
			edited.TrustedImage = &old
			tc.edit(&edited)
			next := fence
			next.Pending = &edited
			tx, err := journal.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if advanced, err := advanceJournal(ctx, tx, next.Sequence-1, next, &edited); err != nil || !advanced {
				t.Fatalf("did not reach deferred SQL validation: %t, %v", advanced, err)
			}
			var rejected *pgconn.PgError
			if err := tx.Commit(ctx); !errors.As(err, &rejected) || rejected.Code != "23514" ||
				rejected.ConstraintName != "workload_fence_trusted_image" {
				t.Fatalf("SQL accepted the invalid decision or failed outside its guard: %v", err)
			}
		})
	}
	outcome := put(fence, &command)
	if outcome.Command == nil || !sameJournalCommand(&command, outcome.Command) {
		t.Fatalf("accepted reservation lost its durable proof: %+v", outcome)
	}
}

func (*journalTestWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "fixture-standby"}, nil
}

func (wal *journalTestWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	wal.confirmed.Add(1)
	if wal.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return ErrUnavailable
	}
	return nil
}

func journalTestConfig(t *testing.T) *pgxpool.Config {
	t.Helper()
	config, _ := journalTestConfigWithOwner(t)
	return config
}

func journalTestConfigWithOwner(t *testing.T) (*pgxpool.Config, *pgx.Conn) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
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
	const adminRole = "iori_dl01_admin"
	const database = "iori_fence_journal_test"
	conn, err := pgx.ConnectConfig(ctx, parse(adminRole, "postgres").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	var isolated bool
	if err := conn.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	for _, statement := range []string{
		`CREATE ROLE iori_workload_fence_runtime NOLOGIN`,
		`CREATE ROLE iori_fence_journal_login LOGIN IN ROLE iori_workload_fence_runtime`,
		`CREATE DATABASE iori_fence_journal_test`,
	} {
		if _, err := conn.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			`DROP DATABASE iori_fence_journal_test`,
			`DROP ROLE iori_fence_journal_login`,
			`DROP ROLE iori_workload_fence_runtime`,
		} {
			if _, err := conn.Exec(context.Background(), statement); err != nil {
				t.Error(err)
			}
		}
	})
	owner, err := pgx.ConnectConfig(ctx, parse(adminRole, database).ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	migration, err := os.ReadFile("../../deploy/postgresql/20261205082600_workload_fence.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		string(migration),
		string(migration),
		`GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_fence_runtime`,
	} {
		if _, err := owner.Exec(ctx, statement, pgx.QueryExecModeSimpleProtocol); err != nil {
			var detail *pgconn.PgError
			if errors.As(err, &detail) {
				t.Fatalf("install journal schema: %v at %d, statement at %d: %s", err, detail.Position, detail.InternalPosition, detail.InternalQuery)
			}
			t.Fatal(err)
		}
	}
	return parse("iori_fence_journal_login", database), owner
}
