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

type requestQuotaStore interface {
	SpendRequestQuota(context.Context, string, Address, bool, bool) (time.Duration, error)
}

type quotaFixtureWAL struct {
	generation uint64
	confirmErr error
}

func (w quotaFixtureWAL) Open(_ context.Context, primary Primary) (WALApproval, error) {
	return WALApproval{Generation: w.generation, Primary: primary, Standby: "fixture"}, nil
}

func (w quotaFixtureWAL) Confirm(_ context.Context, approval WALApproval, boundary WALBoundary) error {
	if approval.Generation != w.generation || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("quota confirmation did not carry its approval and WAL boundary")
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
	newStore := func(t *testing.T, pool *pgxpool.Pool, wal WALAuthority) requestQuotaStore {
		t.Helper()
		repo, err := New(pool, wal)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.CheckRuntime(t.Context()); err != nil {
			t.Fatal(err)
		}
		quota, ok := any(repo).(requestQuotaStore)
		if !ok {
			t.Fatal("restricted PostgreSQL store does not implement shared request quota")
		}
		return quota
	}
	first := newStore(t, firstPool, quotaFixtureWAL{generation: 1})
	second := newStore(t, secondPool, quotaFixtureWAL{generation: 1})
	const subject = "service_account:fixture-actor"
	address := Address{AccountID: "fixture-account", ProjectID: "fixture-project", ApplicationID: "app", EnvironmentID: "env"}
	assertSpend := func(t *testing.T, store requestQuotaStore, subject string, address Address, mutation, controller bool, want time.Duration) {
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

	t.Run("same_scope_has_one_concurrent_burst", func(t *testing.T) {
		for _, tc := range []struct {
			name                 string
			mutation, controller bool
			burst                int
			wait                 time.Duration
		}{
			{"normal-read", false, false, 20, time.Second},
			{"normal-write", true, false, 10, 3 * time.Second},
			{"controller-read", false, true, 30, 333334 * time.Microsecond},
			{"controller-write", true, true, 20, 500 * time.Millisecond},
		} {
			t.Run(tc.name, func(t *testing.T) {
				scope := address
				scope.ProjectID = tc.name
				assertSpend(t, first, subject, scope, tc.mutation, tc.controller, 0)
				setAnchor(t, scope.ProjectID, tc.mutation, -time.Hour)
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
					case outcome.retry == tc.wait:
						limited++
					default:
						t.Errorf("retry %v; want %v", outcome.retry, tc.wait)
					}
				}
				if allowed != tc.burst-1 || limited != attempts-allowed {
					t.Fatalf("pooled attempts allowed=%d limited=%d; want %d and %d", allowed, limited, tc.burst-1, attempts-tc.burst+1)
				}
				t.Logf("two pools allowed %d requests and denied %d plus one initial spend", allowed, limited)
			})
		}
	})

	t.Run("unrelated_keys_and_profile_transition", func(t *testing.T) {
		scope := address
		scope.ProjectID = "normal-write"
		assertSpend(t, second, subject, scope, true, true, 500*time.Millisecond)
		assertSpend(t, first, subject, scope, true, false, 3*time.Second)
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
		if retry, err := first.SpendRequestQuota(t.Context(), subject, scope, true, false); retry != 0 || err == nil {
			t.Fatalf("stale WAL generation was accepted: %v (%v)", retry, err)
		}
		setAnchor(t, scope.ProjectID, true, -time.Hour)
		freshPool := reservationFixturePool(t, socket, runtimeRole, database)
		assertSpend(t, newStore(t, freshPool, quotaFixtureWAL{generation: successorGeneration}), subject, scope, true, false, 3*time.Second)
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
		assertSpend(t, second, subject, scope, true, false, 3*time.Second)
		if retry, err := unconfirmed.SpendRequestQuota(t.Context(), subject, scope, true, false); retry != 0 || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed denial returned a quota result: %v (%v)", retry, err)
		}
		if retry, err := second.SpendRequestQuota(t.Context(), "fixture-actor", scope, true, false); retry != 0 || err == nil {
			t.Fatalf("untyped subject was accepted: %v (%v)", retry, err)
		}
		_, err := firstPool.Exec(t.Context(), `DELETE FROM iori.request_quotas`)
		assertReservationSQLState(t, err, "42501")
	})
}
