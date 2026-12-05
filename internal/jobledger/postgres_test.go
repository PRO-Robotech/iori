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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestPostgresJobLedger(t *testing.T) {
	ctx := t.Context()
	config, admin := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first, second := openPostgresJobLedger(t, config, wal), openPostgresJobLedger(t, config, wal)

	t.Run("WAL-confirmed absence and one reservation across pools", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("race")
		if got, err := first.ReadGate(ctx, gate.Scope); got != nil || err != nil {
			t.Fatalf("absent gate: %+v %v", got, err)
		}
		if got, err := first.Read(ctx, ticket.Key); got != nil || err != nil || wal.confirmed.Load() != 2 {
			t.Fatalf("absent entry: %+v %v (confirmed=%d)", got, err, wal.confirmed.Load())
		}
		if _, permit, err := first.Reserve(ctx, ticket); permit || !errors.Is(err, ErrStale) {
			t.Fatalf("reservation with no gate: permit=%t %v", permit, err)
		}
		openPostgresJobGate(t, first, gate)
		if replay, err := second.Close(ctx, gate); err != nil || !replay.Open {
			t.Fatalf("idempotent close over open epoch: %+v %v", replay, err)
		}
		attempts := racePostgresJobPermits(first, second, func(s *Postgres) (bool, error) {
			entry, permit, err := s.Reserve(ctx, ticket)
			if err == nil && (entry.Ticket != ticket || entry.State != Reserved) {
				err = fmt.Errorf("unexpected entry: %+v", entry)
			}
			return permit, err
		})
		requireOnePostgresJobPermit(t, attempts)

		changed := ticket
		changed.ImageDigest = postgresJobTestDigest("f")
		if _, permit, err := second.Reserve(ctx, changed); permit || !errors.Is(err, ErrConflict) {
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
		if _, err := second.Open(ctx, reassignedGate); !errors.Is(err, ErrConflict) {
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
		if _, permit, err := second.Reserve(ctx, other); permit || !errors.Is(err, ErrConflict) {
			t.Fatalf("placement or owner altered logical uniqueness: permit=%t %v", permit, err)
		}
		other.Key.RunKey, other.Slot = "different-run", ticket.Slot
		if _, permit, err := second.Reserve(ctx, other); permit || !errors.Is(err, ErrConflict) {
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
		if _, err := second.Open(ctx, successor); !errors.Is(err, ErrDenied) {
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
				_, permit, err := s.Reserve(ctx, ticket)
				return permit, err
			}
			_, permit, err := s.Reserve(ctx, alternate)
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
			_, permit, err := s.Reserve(ctx, candidate)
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
		if entry, permit, err := second.Reserve(ctx, reserved); err != nil || permit || entry.State != Reserved {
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
		if entry, permit, err := first.Reserve(ctx, other); err != nil || !permit || entry.State != Reserved {
			t.Fatalf("reservation consumed a different owner's capacity: %+v permit=%t %v", entry, permit, err)
		}
		created, err := first.Resolve(ctx, reserved, Physical{UID: "owner-capacity-uid", Kind: PhysicalRun})
		if err != nil || created.State != Created {
			t.Fatalf("settle winning dispatch: %+v %v", created, err)
		}
		if entry, permit, err := second.Reserve(ctx, waiting); err != nil || !permit || entry.State != Reserved {
			t.Fatalf("observed dispatch did not release owner capacity: %+v permit=%t %v", entry, permit, err)
		}
		if pending, err := second.Pending(ctx, reserved.Scope); err != nil || len(pending) != 1 || pending[0] != created {
			t.Fatalf("created Job is still required for drain: %+v %v", pending, err)
		}
	})

	t.Run("exact closed successor fences an older reservation once", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("fenced")
		openPostgresJobGate(t, first, gate)
		if _, permit, err := first.Reserve(ctx, ticket); err != nil || !permit {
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
		if _, err := second.Open(ctx, gate); !errors.Is(err, ErrStale) {
			t.Fatalf("old gate opened again: %v", err)
		}
		if _, err := second.Open(ctx, successor); !errors.Is(err, ErrDenied) {
			t.Fatalf("unresolved reservation failed to block opening: %v", err)
		}
		requireOnePostgresJobPermit(t, racePostgresJobPermits(first, second, func(s *Postgres) (bool, error) {
			return s.ClaimFence(ctx, successor, ticket)
		}))
		if current, err := first.Read(ctx, ticket.Key); err != nil || current == nil || !current.FenceClaimed || current.State != Reserved {
			t.Fatalf("claimed dispatch state: %+v %v", current, err)
		}
		fence := Physical{UID: "fence-uid", Kind: PhysicalFence}
		if entry, err := second.Resolve(ctx, ticket, fence); err != nil || entry.State != Fenced || entry.Object != fence {
			t.Fatalf("durable fence observation: %+v %v", entry, err)
		}
		if opened, err := second.Open(ctx, successor); err != nil || !opened.Open {
			t.Fatalf("settled successor: %+v %v", opened, err)
		}
	})

	t.Run("WAL failure consumes permission without releasing it", func(t *testing.T) {
		gate, ticket := postgresJobTestTicket("wal")
		openPostgresJobGate(t, first, gate)
		wal.reject.Store(true)
		t.Cleanup(func() { wal.reject.Store(false) })
		if _, permit, err := first.Reserve(ctx, ticket); permit || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed reservation permit=%t %v", permit, err)
		}
		if got, err := first.ReadGate(ctx, gate.Scope); got != nil || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed read leaked gate: %+v %v", got, err)
		}
		wal.reject.Store(false)
		if entry, permit, err := second.Reserve(ctx, ticket); err != nil || permit || entry.State != Reserved {
			t.Fatalf("replay dispatched already committed reservation: %+v permit=%t %v", entry, permit, err)
		}
		successor := nextPostgresJobGate(gate)
		if _, err := first.Close(ctx, successor); err != nil {
			t.Fatal(err)
		}
		wal.reject.Store(true)
		if permit, err := first.ClaimFence(ctx, successor, ticket); permit || !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("unconfirmed fence permit=%t %v", permit, err)
		}
		wal.reject.Store(false)
		if permit, err := second.ClaimFence(ctx, successor, ticket); permit || err != nil {
			t.Fatalf("release after uncertain claim: permit=%t %v", permit, err)
		}
		if _, err := second.Open(ctx, successor); !errors.Is(err, ErrDenied) {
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
			seed.Queue(insertRun, postgresTicketArgs(candidate)...)
			seed.Queue(markCreated, append(postgresRunKeyArgs(candidate.Key), fmt.Sprintf("created-uid-%d", sequence))...)
		}
		if err := first.pool.SendBatch(ctx, &seed).Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := second.Pending(ctx, gate.Scope); got != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("overflow returned a potentially actionable partial result: rows=%d %v", len(got), err)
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
		if _, err := first.pool.Exec(ctx, insertRun, postgresTicketArgs(ticket)...); !errors.As(err, &rejected) || rejected.Code != "23514" {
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

func postgresJobTestDigest(hex string) string { return "sha256:" + strings.Repeat(hex, 64) }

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
	if open, err := ledger.Open(t.Context(), gate); err != nil || !open.Open || open.Pair != gate.Pair {
		t.Fatalf("activate Job gate: %+v %v", open, err)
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

func postgresJobLedgerFixture(t *testing.T) (*pgxpool.Config, *pgx.Conn) {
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
	migration, err := os.ReadFile("../../deploy/postgresql/20261205130000_job_ledger.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`SET ROLE iori_job_ledger_test_owner`,
		string(migration),
		string(migration),
		`RESET ROLE`,
		`GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_ledger_runtime`,
	} {
		if _, err := admin.Exec(ctx, query, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("install job ledger schema: %v", err)
		}
	}
	return parse("iori_job_ledger_test_login", database), admin
}
