// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

func TestWorkloadPlanStoresOpenWithoutPostgres(t *testing.T) {
	type planReader interface {
		FindApprovedWorkloadPlan(context.Context, effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error)
		Close()
	}
	for _, test := range []struct {
		contract store.DatabaseContract
		open     func(context.Context, *pgxpool.Config, store.WALAuthority) (planReader, error)
	}{
		{store.ContractWorkloadPlan, func(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (planReader, error) {
			return OpenPostgresStore(ctx, config, authority)
		}},
		{store.ContractDeploymentAdmission, func(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (planReader, error) {
			return OpenPostgresDeploymentPodAdmissionReader(ctx, config, authority)
		}},
	} {
		t.Run(string(test.contract), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config, err := pgxpool.ParseConfig("host=127.0.0.1 dbname=iori user=" + test.contract.Login() + " sslmode=disable pool_min_conns=1 pool_min_idle_conns=1")
				if err != nil {
					t.Fatal(err)
				}
				var dials atomic.Int32
				config.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, errors.New("private connection details")
				}
				raw := &planFixtureAuthority{}
				// Absence of a WAL publication must not delay starting either
				// journal, and an unscoped client cannot construct a handle.
				if _, err := test.open(t.Context(), config, raw); !errors.Is(err, errPlanStore) {
					t.Fatalf("unscoped client opened a plan journal: %v", err)
				}
				journal, err := test.open(t.Context(), config, &testpostgres.WorkloadPlanPublication{WAL: raw})
				if err != nil {
					t.Fatal(err)
				}
				defer journal.Close()
				synctest.Wait()
				if dials.Load() != 0 {
					t.Fatal("opening a plan journal dialed PostgreSQL")
				}
				got, err := journal.FindApprovedWorkloadPlan(t.Context(), planFixture("frontend", "profile").Selection)
				if got != nil || err != errPlanStore || dials.Load() == 0 {
					t.Fatalf("database failure escaped the attempted operation: plan=%v err=%v", got, err)
				}
			})
		})
	}
}
