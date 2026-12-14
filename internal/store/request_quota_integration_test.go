// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type quotaFixtureWAL struct {
	generation   uint64
	confirmErr   error
	confirmCheck func(context.Context) error
}

func (w quotaFixtureWAL) Open(_ context.Context, primary Primary) (WALApproval, error) {
	return WALApproval{Generation: w.generation, Primary: primary, Standby: "fixture"}, nil
}

func (w quotaFixtureWAL) Confirm(ctx context.Context, approval WALApproval, boundary WALBoundary) error {
	if approval.Generation != w.generation || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("quota confirmation did not carry its approval and WAL boundary")
	}
	if w.confirmCheck != nil {
		if err := w.confirmCheck(ctx); err != nil {
			return err
		}
	}
	return w.confirmErr
}

func TestRequestQuotaPostgreSQL(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_quota_runtime", "iori_quota_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_quota_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_quota_test`); err != nil {
			t.Errorf("remove quota fixture database: %v", err)
		}
	})
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_quota_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_quota_runtime`); err != nil {
			t.Errorf("remove quota fixture role: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_quota_runtime`)
	firstPool := reservationFixturePool(t, socket, runtimeRole, database)
	secondPool := reservationFixturePool(t, socket, runtimeRole, database)
	newStore := func(t *testing.T, pool *pgxpool.Pool, wal WALAuthority) *Store {
		t.Helper()
		repo, err := New(pool, wal)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.CheckRuntime(t.Context()); err != nil {
			t.Fatal(err)
		}
		return repo
	}
	first := newStore(t, firstPool, quotaFixtureWAL{generation: 1})
	second := newStore(t, secondPool, quotaFixtureWAL{generation: 1})
	const subject = "service_account:fixture-actor"
	address := Address{AccountID: "fixture-account", ProjectID: "fixture-project", ApplicationID: "app", EnvironmentID: "env"}
	assertSpend := func(t *testing.T, store *Store, subject string, address Address, mutation, controller bool, want time.Duration) {
		t.Helper()
		if retry, err := store.SpendRequestQuota(t.Context(), subject, address, mutation, controller); err != nil || retry != want {
			t.Fatalf("quota retry %v (%v); want %v", retry, err, want)
		}
	}
	setAnchor := func(t *testing.T, project string, mutation bool, ago time.Duration) {
		t.Helper()
		tag, err := admin.Exec(t.Context(), `UPDATE iori.request_quotas
			SET refilled_at = clock_timestamp() - ($1::bigint * interval '1 microsecond')
			WHERE account_id = 'fixture-account' AND project_id = $2 AND subject_id = $3 AND mutation = $4`, ago.Microseconds(), project, subject, mutation)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("set one quota clock anchor: %v (%v)", tag, err)
		}
	}

	t.Run("remote_confirmation_releases_serving_session", func(t *testing.T) {
		config := firstPool.Config()
		config.MaxConns = 1
		pool, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)

		var confirmationCalls int
		refused := errors.New("remote standby did not confirm the boundary")
		repo := newStore(t, pool, quotaFixtureWAL{
			generation: 1,
			confirmErr: refused,
			confirmCheck: func(ctx context.Context) error {
				confirmationCalls++
				idle := pool.AcquireAllIdle(ctx)
				for _, conn := range idle {
					defer conn.Release()
				}
				if len(idle) != 1 {
					return errors.New("serving session is still leased during remote confirmation")
				}
				var one int
				return idle[0].QueryRow(ctx, `SELECT 1`).Scan(&one)
			},
		})
		target := address
		target.ProjectID = "confirm-releases-serving-session"
		retry, err := repo.SpendRequestQuota(t.Context(), subject, target, true, false)
		if retry != 0 || !errors.Is(err, refused) || confirmationCalls != 1 {
			t.Fatalf("remote confirmation returned retry %v and error %v after %d calls", retry, err, confirmationCalls)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.request_quotas
			WHERE account_id = 'fixture-account' AND project_id = 'confirm-releases-serving-session'`)
	})

	t.Run("same_scope_has_one_concurrent_burst", func(t *testing.T) {
		for _, tc := range []struct {
			name                 string
			mutation, controller bool
			burst                int
			wait                 time.Duration
			cold                 bool
		}{
			{"normal-read", false, false, 20, 5 * time.Minute, false},
			{"normal-write", true, false, 10, 5 * time.Minute, false},
			{"controller-read", false, true, 30, 5 * time.Minute, false},
			{"controller-write", true, true, 20, 5 * time.Minute, false},
			{"cold-normal-write", true, false, 10, 3 * time.Second, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				scope := address
				scope.ProjectID = tc.name
				seeded := 0
				if !tc.cold {
					assertSpend(t, first, subject, scope, tc.mutation, tc.controller, 0)
					setAnchor(t, scope.ProjectID, tc.mutation, -time.Hour)
					seeded = 1
				}
				const attempts = 36
				type result struct {
					retry time.Duration
					err   error
				}
				results := make(chan result, attempts)
				start := make(chan struct{})
				for n := range attempts {
					store := first
					if n%2 == 0 {
						store = second
					}
					target := scope
					target.ApplicationID = fmt.Sprint("app-", n%4)
					target.EnvironmentID = fmt.Sprint("env-", n)
					go func() {
						<-start
						retry, err := store.SpendRequestQuota(t.Context(), subject, target, tc.mutation, tc.controller)
						results <- result{retry, err}
					}()
				}
				close(start)
				var allowed, limited int
				for range attempts {
					outcome := <-results
					switch {
					case outcome.err != nil:
						t.Errorf("quota spend failed: %v", outcome.err)
					case outcome.retry == 0:
						allowed++
					case outcome.retry == tc.wait || (tc.cold && 0 < outcome.retry && outcome.retry < tc.wait):
						limited++
					default:
						t.Errorf("retry %v; want %v", outcome.retry, tc.wait)
					}
				}
				wantAllowed := tc.burst - seeded
				if allowed != wantAllowed || limited != attempts-wantAllowed {
					t.Fatalf("pooled attempts allowed=%d limited=%d; want %d and %d", allowed, limited, wantAllowed, attempts-wantAllowed)
				}
				t.Logf("two pools allowed %d requests and denied %d, with %d initial spends", allowed, limited, seeded)
			})
		}
	})

	t.Run("policy_change_clamps_credit_and_discards_prior_time", func(t *testing.T) {
		scope := address
		scope.ProjectID = "policy-change"
		assertSpend(t, first, subject, scope, true, true, 0)
		assertBalance := func(wantTokens int64) {
			t.Helper()
			var credit int64
			err := admin.QueryRow(t.Context(), `SELECT credit FROM iori.request_quotas
				WHERE account_id = $1 AND project_id = $2 AND subject_id = $3 AND mutation`, scope.AccountID, scope.ProjectID, subject).Scan(&credit)
			if err != nil || credit != wantTokens*60000000 {
				t.Fatalf("want %d tokens, got %d credit units (%v)", wantTokens, credit, err)
			}
		}
		setAnchor(t, scope.ProjectID, true, time.Hour)
		assertSpend(t, second, subject, scope, true, false, 0)
		assertBalance(9)
		setAnchor(t, scope.ProjectID, true, time.Hour)
		assertSpend(t, first, subject, scope, true, true, 0)
		assertBalance(8)
	})

	t.Run("unrelated_keys_and_profile_transition", func(t *testing.T) {
		scope := address
		scope.ProjectID = "normal-write"
		assertSpend(t, second, subject, scope, true, true, 5*time.Minute)
		assertSpend(t, first, subject, scope, true, false, 5*time.Minute)
		setAnchor(t, scope.ProjectID, true, -2*time.Second)
		if retry, err := first.SpendRequestQuota(t.Context(), subject, scope, true, false); err != nil || retry <= 4*time.Second || retry > 5*time.Second {
			t.Fatalf("retry should include lag behind the refill anchor: %v (%v)", retry, err)
		}
		assertSpend(t, second, subject, scope, false, false, 0)
		assertSpend(t, second, "user:fixture-actor", scope, true, false, 0)
		other := scope
		other.ProjectID = "other-project"
		assertSpend(t, second, subject, other, true, false, 0)
		other = scope
		other.AccountID = "other-account"
		assertSpend(t, second, subject, other, true, false, 0)
	})

	t.Run("owner_change_stale_approval_and_reopen", func(t *testing.T) {
		scope := address
		scope.ProjectID = "normal-write"
		setAnchor(t, scope.ProjectID, true, time.Hour)
		const successorGeneration = ^uint64(0)
		successor := newStore(t, secondPool, quotaFixtureWAL{generation: successorGeneration})
		assertSpend(t, successor, subject, scope, true, false, 3*time.Second)
		if retry, err := first.SpendRequestQuota(t.Context(), subject, scope, true, false); retry != 0 {
			t.Fatalf("stale WAL generation returned a quota decision: %v (%v)", retry, err)
		} else {
			assertReservationSQLState(t, err, "55000")
		}
		setAnchor(t, scope.ProjectID, true, -time.Hour)
		freshPool := reservationFixturePool(t, socket, runtimeRole, database)
		assertSpend(t, newStore(t, freshPool, quotaFixtureWAL{generation: successorGeneration}), subject, scope, true, false, 5*time.Minute)
		setAnchor(t, scope.ProjectID, true, 4*time.Second)
		assertSpend(t, successor, subject, scope, true, false, 0)
		if retry, err := successor.SpendRequestQuota(t.Context(), subject, scope, true, false); err != nil || retry < time.Second || retry > 2*time.Second {
			t.Fatalf("refill should accrue fractional credit without overspending: %v (%v)", retry, err)
		}
	})

	t.Run("unconfirmed_and_restricted_transactions", func(t *testing.T) {
		scope := address
		scope.ProjectID = "unconfirmed"
		unconfirmed := newStore(t, firstPool, quotaFixtureWAL{generation: 1, confirmErr: errors.New("standby not confirmed")})
		if retry, err := unconfirmed.SpendRequestQuota(t.Context(), subject, scope, true, false); retry != 0 || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed transaction returned an admission: %v (%v)", retry, err)
		}
		setAnchor(t, scope.ProjectID, true, -time.Hour)
		for range 9 {
			assertSpend(t, second, subject, scope, true, false, 0)
		}
		assertSpend(t, second, subject, scope, true, false, 5*time.Minute)
		if retry, err := unconfirmed.SpendRequestQuota(t.Context(), subject, scope, true, false); retry != 0 || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed denial returned a quota result: %v (%v)", retry, err)
		}
		if retry, err := second.SpendRequestQuota(t.Context(), "fixture-actor", scope, true, false); retry != 0 || err == nil {
			t.Fatalf("untyped subject was accepted: %v (%v)", retry, err)
		}
		_, err := firstPool.Exec(t.Context(), `DELETE FROM iori.request_quotas`)
		assertReservationSQLState(t, err, "42501")
	})

	t.Run("local_flush_checks_the_sampled_session", func(t *testing.T) {
		ctx := t.Context()
		conn, err := firstPool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		var pending string
		if err := conn.QueryRow(ctx, `SELECT pg_catalog.pg_logical_emit_message(false, 'iori.wal.fixture', ''::bytea, false)::text`).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		session, err := sampleSession(ctx, conn, true)
		if err != nil {
			t.Fatal(err)
		}
		session.InsertLSN = pending
		otherBackend := session
		otherBackend.backendPID++
		if err := flushLocalWAL(ctx, conn, otherBackend); !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("different backend advanced local WAL: %v", err)
		}
		if err := flushLocalWAL(ctx, conn, session); err != nil {
			t.Fatal(err)
		}
		var covered bool
		if err := conn.QueryRow(ctx, `SELECT pg_catalog.pg_current_wal_flush_lsn() >= $1::text::pg_lsn`, pending).Scan(&covered); err != nil || !covered {
			t.Fatalf("local flush did not cover the original boundary: %v", err)
		}
		reservationFixtureExec(t, admin, `REVOKE EXECUTE ON FUNCTION pg_catalog.pg_logical_emit_message(boolean,text,bytea,boolean) FROM PUBLIC`)
		if _, err := conn.Exec(ctx, `SELECT pg_catalog.pg_logical_emit_message(false, 'iori.wal.fixture', ''::bytea, true)`); err == nil {
			t.Fatal("runtime still has permission to emit a WAL marker")
		} else {
			assertReservationSQLState(t, err, "42501")
		}
		if err := flushLocalWAL(ctx, conn, session); err != nil {
			t.Fatalf("restricted runtime should proceed to the original remote proof: %v", err)
		}
		if _, err := conn.Exec(ctx, `SET plan_cache_mode = force_generic_plan`); err != nil {
			t.Fatal(err)
		}
		reservationFixtureExec(t, admin, `REVOKE EXECUTE ON FUNCTION pg_catalog.pg_current_wal_flush_lsn() FROM PUBLIC`)
		if _, err := conn.Exec(ctx, `SELECT pg_catalog.pg_current_wal_flush_lsn()`); err == nil {
			t.Fatal("runtime still has permission to observe local flush")
		} else {
			assertReservationSQLState(t, err, "42501")
		}
		for _, checkLocalFlush := range []bool{false, true} {
			sample, err := sampleSession(ctx, conn, checkLocalFlush)
			if err != nil || sample.Primary != session.Primary || sample.InsertLSN == "" || sample.localFlushBehind {
				t.Fatalf("restricted runtime could not sample the original WAL boundary: %+v, %v", sample, err)
			}
		}
	})
}
