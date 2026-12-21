// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func OpenFixture(t *testing.T) (*pgxpool.Pool, *PostgresStore, func() uint64) {
	t.Helper()
	admin, config := planStoreFixture(t)
	authority := &planFixtureAuthority{}
	storage, err := OpenPostgresStore(t.Context(), config, publishedPlanFixture(t, admin, authority))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(storage.Close)
	return admin, storage, authority.confirms.Load
}
