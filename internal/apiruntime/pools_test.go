// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The test observer uses an independent management connection. Production
// receives exactly these database and login OIDs over the WAL transport.
type runtimeTestGrant struct {
	runtimeWAL
	contract        store.DatabaseContract
	database, login uint32
}

func (w runtimeWAL) ForDatabaseContract(c store.DatabaseContract, database, login uint32) store.WALAuthority {
	if c != store.ContractAPIRuntime && c != store.ContractAPIReport || database == 0 || login == 0 {
		return nil
	}
	return runtimeTestGrant{w, c, database, login}
}
func (g runtimeTestGrant) ReadDatabaseGrant(ctx context.Context, _ store.WALBoundary) (time.Time, error) {
	if g.calls != nil {
		g.calls.Add(1)
	}
	if g.offline != nil && g.offline.Load() {
		return time.Time{}, store.ErrWALAuthorityUnavailable
	}
	if g.catalog != nil {
		report := g.contract == store.ContractAPIReport
		username := "iori_runtime_fixture"
		if report {
			username = "iori_verified_report_fixture"
		}
		db, login, err := store.ObserveRuntimeLogin(ctx, g.catalog, "iori_api_runtime_test", username, report)
		if err != nil || db != g.database || login != g.login {
			return time.Time{}, store.ErrWALAuthorityUnavailable
		}
	}
	return time.Now(), ctx.Err()
}
func (g runtimeTestGrant) ReadWALReadiness(ctx context.Context, b store.WALBoundary) (error, error) {
	if _, err := g.ReadDatabaseGrant(ctx, b); err != nil {
		return err, nil
	}
	return g.runtimeWAL.ReadWALReadiness(ctx, b)
}
func (g runtimeTestGrant) Open(ctx context.Context, p store.Primary) (store.WALApproval, error) {
	if _, err := g.ReadDatabaseGrant(ctx, store.WALBoundary{Primary: p}); err != nil {
		return store.WALApproval{}, err
	}
	return g.runtimeWAL.Open(ctx, p)
}
func (g runtimeTestGrant) Confirm(ctx context.Context, a store.WALApproval, b store.WALBoundary) error {
	if _, err := g.ReadDatabaseGrant(ctx, b); err != nil {
		return err
	}
	return g.runtimeWAL.Confirm(ctx, a, b)
}

func (w *runtimePoolWAL) ForDatabaseContract(contract store.DatabaseContract, database, login uint32) store.WALAuthority {
	if contract != store.ContractAPIRuntime || database == 0 || login == 0 {
		return nil
	}
	return w
}
func (w *runtimePoolWAL) ReadDatabaseGrant(ctx context.Context, _ store.WALBoundary) (time.Time, error) {
	return time.Now(), ctx.Err()
}

func TestRuntimePoolsStartBeforeControllerPublication(t *testing.T) {
	profile, err := pgxpool.ParseConfig("host=127.0.0.1 port=1 dbname=iori user=iori_api sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	profile.MinConns, profile.MinIdleConns = 0, 0
	var calls, dials atomic.Int32
	profile.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { dials.Add(1); return errors.New("unexpected dial") }
	pools, err := openRuntimePools(t.Context(), profile, nil, runtimeWAL{calls: &calls})
	if err != nil {
		t.Fatal(err)
	}
	pools.close()
	if dials.Load() != 0 || calls.Load() != 0 {
		t.Fatalf("startup performed %d PostgreSQL dials and %d publication reads", dials.Load(), calls.Load())
	}
	if _, err := openRuntimePools(t.Context(), profile, nil, struct{ store.WALAuthority }{runtimeWAL{}}); !errors.Is(err, store.ErrWALAuthorityUnavailable) {
		t.Fatalf("unscoped WAL authority admitted: %v", err)
	}
}

func TestRuntimePoolsBudgetForIndependentLogins(t *testing.T) {
	base, err := pgxpool.ParseConfig("host=127.0.0.1 port=1 dbname=iori user=iori_api sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	base.MinConns, base.MinIdleConns = 0, 0
	report := base.Copy()
	report.ConnConfig.User = store.ContractAPIReport.Login()
	transition := &TrustedBuildTransitionConfig{ReportDatabase: report}
	for _, test := range []struct {
		limit   int32
		profile *TrustedBuildTransitionConfig
		want    []int32
	}{
		{3, nil, nil}, {4, nil, []int32{1, 1, 1, 1}},
		{4, transition, nil}, {5, transition, []int32{1, 1, 1, 1, 1}},
		{12, transition, []int32{4, 3, 3, 1, 1}}, {20, nil, []int32{5, 3, 3, 1}},
	} {
		base.MaxConns = test.limit
		pools, err := openRuntimePools(t.Context(), base, test.profile, runtimeWAL{})
		if test.want == nil {
			if err == nil {
				pools.close()
				t.Fatalf("accepted %d connections", test.limit)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		got := pools.entries()
		if len(got) != len(test.want) {
			pools.close()
			t.Fatal("wrong number of diagnostic pools")
		}
		for i, entry := range got {
			if max := (*entry.pool).Stat().MaxConns(); max != test.want[i] {
				t.Errorf("%d connections: %s pool has %d slots, want %d", test.limit, entry.name, max, test.want[i])
			}
		}
		pools.close()
	}
}
