// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestObserveDatabaseGrants(t *testing.T) {
	const databaseOID uint32 = 16390
	for _, tc := range []struct {
		name       string
		err        error
		oid, login uint32
	}{
		{"valid", nil, databaseOID, 16502},
		{"missing schema", pgx.ErrNoRows, 0, 0},
		{"query failure after scanning", errors.New("catalog query failed"), databaseOID, 16502},
		{"missing login", nil, databaseOID, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			query := catalogQueryFunc(func(ctx context.Context, _ string, _ ...any) pgx.Row {
				calls++
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > catalogObservationTimeout {
					t.Fatal("catalog query must have a bounded deadline")
				}
				return catalogScanFunc(func(dest ...any) error {
					if calls == 1 {
						*dest[0].(*uint32), *dest[1].(*uint32) = tc.oid, tc.login
						return tc.err
					}
					*dest[0].(*uint32), *dest[1].(*uint32) = databaseOID, uint32(16501+calls)
					return nil
				})
			})
			started := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), catalogObservationTimeout)
			defer cancel()
			recoveries := 0
			got := readGrantSet(ctx, query, databaseGrantChecks[:], func() error { recoveries++; return nil })
			if (recoveries == 1) != (tc.err != nil || tc.login == 0) {
				t.Fatalf("unexpected recoveries %d", recoveries)
			}
			if calls != len(got) {
				t.Fatalf("catalog returned %d grants after %d queries", len(got), calls)
			}
			seen := map[store.DatabaseContract]bool{}
			for i, grant := range got {
				if i == 0 && (tc.err != nil || tc.login == 0) {
					if grant != (DatabaseGrant{}) {
						t.Fatal("failed catalog query published a grant")
					}
					continue
				}
				if !grant.Contract.Valid() || seen[grant.Contract] || grant.DatabaseOID != databaseOID || grant.LoginOID != uint32(16502+i) || grant.ObservedAt.Before(started) {
					t.Fatalf("invalid grant %d: %#v", i, grant)
				}
				seen[grant.Contract] = true
			}
		})
	}
	t.Run("too little time before publication deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), catalogObservationTimeout)
		defer cancel()
		if got := observeDatabaseGrants(ctx, nil); got != (DatabaseGrants{}) {
			t.Fatal("catalog grants without a query")
		}
	})
}

func TestDedicatedDatabasePublishesOnlyTheWorkloadPlanContract(t *testing.T) {
	checks := databaseGrantChecksFor("independent_workload_plans")
	if len(checks) != 1 || checks[0].contract != store.ContractWorkloadPlan {
		t.Fatal("a dedicated workload plan database can publish other contracts")
	}
}

func TestPostgresSenderEvidenceBindsReplicationSubject(t *testing.T) {
	before := streamSample{
		pid: 42, backendStart: time.Now(),
		client: ReplicationClient{Role: "streaming_replica", SubjectDN: "/CN=iori-postgres-replication", IssuerDN: "/CN=Iori Kind iori-postgres CA", Serial: "19"},
	}
	if !before.sameSender(before) {
		t.Fatal("refused the same replication sender")
	}
	for _, subject := range []string{"/CN=streaming_replica", "/CN=kaname-postgres-replication"} {
		after := before
		after.client.SubjectDN = subject
		if before.sameSender(after) {
			t.Fatalf("accepted a replication sender with changed subject %q", subject)
		}
	}
}

type catalogQueryFunc func(context.Context, string, ...any) pgx.Row

func (f catalogQueryFunc) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return f(ctx, sql, args...)
}

type catalogScanFunc func(...any) error

func (f catalogScanFunc) Scan(dest ...any) error {
	return f(dest...)
}
