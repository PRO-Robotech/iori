// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

type cliSessionFixtureWAL struct {
	confirms atomic.Int64
	failAt   atomic.Int64
}

func (*cliSessionFixtureWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "fixture"}, nil
}

func (w *cliSessionFixtureWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if approval.Primary != boundary.Primary || boundary.InsertLSN == "" || w.confirms.Add(1) == w.failAt.Load() {
		return store.ErrWALUnavailable
	}
	return nil
}

func TestPostgresCLISessionStorageFencesAndQuota(t *testing.T) {
	ctx := t.Context()
	admin, writer, secondPool := sessionPostgresFixture(t)
	wal := &cliSessionFixtureWAL{}
	keys := storageTestKeys(t, "prior")
	scope := storageTestScope()
	first, err := newPostgresSessionStorage(writer, wal, scope, keys)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newPostgresSessionStorage(secondPool, wal, scope, storageTestKeys(t, "current"))
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddr("192.0.2.1")
	const bearer = "synthetic-Kaname-bearer-for-CLI-storage"
	oauthState, browserID := s256("test OAuth state"), s256("test browser identifier")
	verifier := s256("test OAuth verifier")
	created, err := first.create(ctx, peer, func(now time.Time) (*session, error) {
		return &session{id: newSessionToken(), expiresAt: now.Add(sessionLifetime), phase: waitingOAuth,
			browserID: browserID, oauthState: oauthState, oauthVerifier: verifier}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	lookup := sessionLookup{sessionByID, created.entry.id}
	var unscoped int
	if err := writer.QueryRow(ctx, `SELECT count(*) FROM iori.cli_login_sessions`).Scan(&unscoped); err != nil || unscoped != 0 {
		t.Fatal("the API writer could read a login row outside its transaction scope")
	}
	if read, err := second.read(ctx, lookup); err != nil || read.entry.oauthVerifier != verifier || read.version != 1 {
		t.Fatal("another replica could not read the exact committed ceremony")
	}
	foreign := scope
	foreign.Audience = "https://openbao.example.test:8200"
	other, err := newPostgresSessionStorage(secondPool, wal, foreign, keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.read(ctx, lookup); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("session appeared in the Vault OAuth scope")
	}
	verifyCLISessionScope(t, writer, first, other)
	assertOneWinner := func(selector sessionLookup, expected int64, apply func(*session, time.Time) (sessionChange, error)) {
		t.Helper()
		results := make(chan error, 8)
		for range 4 {
			for _, replica := range []*postgresSessionStorage{first, second} {
				go func(replica *postgresSessionStorage) {
					_, err := replica.change(ctx, selector, expected, apply)
					results <- err
				}(replica)
			}
		}
		var wins int
		for range 8 {
			err := <-results
			if err == nil {
				wins++
			} else if !errors.Is(err, ErrSessionNotFound) {
				t.Error("unexpected durable session failure", err)
			}
		}
		if wins != 1 {
			t.Fatalf("exclusive session transition had %d winners", wins)
		}
	}
	assertOneWinner(sessionLookup{sessionByOAuth, oauthState}, 0, func(entry *session, _ time.Time) (sessionChange, error) {
		if entry.phase != waitingOAuth || !sameSecret(entry.browserID, browserID) {
			return sessionUnchanged, ErrSessionNotFound
		}
		entry.phase, entry.oauthState, entry.oauthVerifier = exchangingOAuth, "", ""
		return sessionWrite, nil
	})
	if _, err := second.change(ctx, lookup, 1, func(_ *session, _ time.Time) (sessionChange, error) {
		t.Fatal("a replica with the old row version reached finalization")
		return sessionDelete, nil
	}); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("stale completion did not fail closed")
	}
	next, err := second.change(ctx, lookup, 2, func(entry *session, now time.Time) (sessionChange, error) {
		entry.phase = waitingRedeem
		entry.credential = SessionCredential{AccessToken: bearer, ExpiresAt: now.Add(time.Minute)}
		return sessionWrite, nil
	})
	if err != nil || next != 3 {
		t.Fatalf("could not finish the fenced exchange: %v", err)
	}
	var sealed []byte
	if err := admin.QueryRow(ctx, `SELECT sealed FROM iori.cli_login_sessions WHERE scope = $1`, first.scope[:]).Scan(&sealed); err != nil ||
		bytes.Contains(sealed, []byte(bearer)) || bytes.Contains(sealed, []byte(verifier)) || bytes.Contains(sealed, []byte(browserID)) {
		t.Fatal("stored exchange exposed plaintext")
	}
	assertOneWinner(lookup, next, func(entry *session, _ time.Time) (sessionChange, error) {
		if entry.phase != waitingRedeem || entry.credential.AccessToken != bearer {
			return sessionUnchanged, ErrSessionNotFound
		}
		return sessionDelete, nil
	})
	if _, err := first.read(ctx, lookup); !errors.Is(err, ErrSessionNotFound) {
		t.Fatal("consumed session was still available after reopening the database")
	}

	// Either active key still observes the whole peer quota once both replicas know the ring.
	build := func(now time.Time) (*session, error) {
		return &session{id: newSessionToken(), expiresAt: now.Add(sessionLifetime)}, nil
	}
	for i := 1; i < maxCreatePerPeer; i++ {
		if _, err := first.create(ctx, peer, build); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := second.create(ctx, peer, build); !errors.Is(err, ErrSessionRateLimited) {
		t.Fatal("another API replica bypassed the shared peer quota")
	}
	if _, err := second.create(ctx, netip.MustParseAddr("192.0.2.2"), build); err != nil {
		t.Fatal("peer quota affected an independent peer", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE iori.cli_login_sessions SET expires_at = pg_catalog.now() - interval '1 second'`); err != nil {
		t.Fatal("could not stage expired fixture rows")
	}
	if pruned, err := second.pruneExpired(ctx); err != nil || pruned != maxCreatePerPeer {
		t.Fatalf("could not prune expired sessions: count %d, error %v", pruned, err)
	}
}

func verifyCLISessionScope(t *testing.T, writer *pgxpool.Pool, primary, other *postgresSessionStorage) {
	t.Helper()
	ctx := t.Context()
	var preTenant bool
	if err := primary.scopedTransaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, `SELECT coalesce(pg_catalog.current_setting('iori.account_id', true), '') = ''
			AND coalesce(pg_catalog.current_setting('iori.project_id', true), '') = ''`).Scan(&preTenant)
		return err == nil, err
	}); err != nil || !preTenant {
		t.Fatal("pre-authentication CLI storage required a synthetic tenant address")
	}
	tx, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal("could not open the restricted CLI session fixture transaction")
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('iori.cli_login_scope', $1, true)`, hex.EncodeToString(other.scope[:])); err != nil {
		t.Fatal("could not bind the alternate session scope")
	}
	result, err := tx.Exec(ctx, `UPDATE iori.cli_login_sessions SET version = version+1 WHERE scope = $1`, primary.scope[:])
	if err != nil || result.RowsAffected() != 0 {
		t.Fatal("the alternate session scope could modify a primary session")
	}
	_, err = tx.Exec(ctx, `INSERT INTO iori.cli_login_sessions (scope, session_hash, expires_at, version, sealed)
		VALUES ($1, $2, pg_catalog.now(), 1, $2)`, primary.scope[:], make([]byte, 32))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatal("the alternate session scope could insert a primary session")
	}
}

func sessionPostgresFixture(t *testing.T) (admin, first, second *pgxpool.Pool) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	if !filepath.IsAbs(socket) {
		t.Fatal("requires the isolated PostgreSQL Unix socket")
	}
	const database = "iori_cli_login_storage_test"
	const writer = "iori_cli_login_fixture_writer"
	open := func(name, role string) *pgxpool.Pool {
		t.Helper()
		cfg, err := pgxpool.ParseConfig("host=/tmp port=5432 user=" + role + " dbname=" + name + " sslmode=disable")
		if err != nil {
			t.Fatal("could not configure the isolated PostgreSQL fixture")
		}
		cfg.ConnConfig.Host = socket
		pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal("could not open the isolated PostgreSQL fixture")
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := open("postgres", "iori_dl01_admin")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatal("requires the isolated PostgreSQL 18 fixture")
	}
	if _, err := cluster.Exec(t.Context(), "CREATE DATABASE "+database); err != nil {
		t.Fatal("could not create the isolated CLI session fixture database")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, "DROP DATABASE "+database); err != nil {
			t.Error("could not remove the isolated CLI session fixture database")
		}
	})
	admin = open(database, "iori_dl01_admin")
	if err := store.Migrate(t.Context(), admin); err != nil {
		t.Fatal("could not apply the Iori migration prefix including CLI sessions", err)
	}
	if _, err := cluster.Exec(t.Context(), "CREATE ROLE "+writer+" LOGIN IN ROLE iori_runtime"); err != nil {
		t.Fatal("could not create the restricted CLI session writer fixture")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, "DROP ROLE "+writer); err != nil {
			t.Error("could not remove the restricted CLI writer fixture")
		}
	})
	first, second = open(database, writer), open(database, writer)
	if err := store.CheckCLILoginRuntime(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckCLILoginRuntime(t.Context(), admin); err == nil {
		t.Fatal("unrestricted PostgreSQL administrator passed CLI runtime admission")
	}
	return admin, first, second
}
