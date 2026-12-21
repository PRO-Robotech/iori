// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// The chart test owns this disposable server. Exercise the controller entry
// points with the actual postInitApplicationSQL, Job contracts and API
// migrations together. Only physical replication is simulated in this test.
func TestInstalledControllerGrantsPostgres(t *testing.T) {
	certs := os.Getenv("IORI_CHART_GRANTS_TLS")
	if certs == "" {
		t.Skip("run through test_iori_order_sql_on_postgres")
	}
	port, err := strconv.ParseUint(os.Getenv("IORI_CHART_GRANTS_PORT"), 10, 16)
	if err != nil || port == 0 || !filepath.IsAbs(certs) {
		t.Fatal("isolated chart fixture required")
	}
	ctx := t.Context()
	config := func(login string) *pgxpool.Config {
		t.Helper()
		identity := map[string]string{
			"iori_wal_observer": "iori_wal_observer",
			scopeDirectoryLogin: "iori_database_qualification_directory",
			scopeRegistrarLogin: "iori_controller",
		}[login]
		const dsn = "host=127.0.0.1 port=%d user=%s dbname=iori sslmode=verify-full sslrootcert=%s sslcert=%s sslkey=%s"
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf(dsn, port, login, filepath.Join(certs, "ca.crt"),
			filepath.Join(certs, identity+".crt"), filepath.Join(certs, identity+".key")))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxConns = 1
		return cfg
	}
	observer, err := pgxpool.NewWithConfig(ctx, config("iori_wal_observer"))
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	var databaseOID uint32
	if err := observer.QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_database
		WHERE datname = pg_catalog.current_database() AND datname = 'iori' AND session_user = 'iori_wal_observer'
		AND pg_catalog.inet_server_addr() = '127.0.0.1'::inet AND pg_catalog.current_setting('cluster_name') = 'iori-dl01'
		AND pg_catalog.current_setting('server_version_num')::integer BETWEEN 180000 AND 189999`).Scan(&databaseOID); err != nil {
		t.Fatal("isolated chart primary required", err)
	}
	if oid, err := store.ObserveCLILoginGrants(ctx, observer); err != nil || oid != databaseOID {
		t.Fatalf("CLI grant publication for the migrated database: %v, expected OID %d, got %d", err, databaseOID, oid)
	}
	wal := new(chartGrantsWAL)
	if err := ConfirmScopeProviderReadiness(ctx, config(scopeRegistrarLogin), wal, "iori-mvp"); err != nil {
		t.Fatal("installed registrar", err)
	}
	directory := config(scopeDirectoryLogin)
	if err := ConfirmScopeDirectoryReadiness(ctx, directory, wal, store.ConfirmMigrationAPIGrants); err != nil {
		t.Fatal("installed directory, enrollment, API and migration grants", err)
	}
	wal.unavailable.Store(true)
	providerTestError(t, ConfirmScopeDirectoryReadiness(ctx, directory, wal, store.ConfirmMigrationAPIGrants), ErrUnavailable)
}

// Unlike the Unix-only unit fixture this primary requires client certificates.
type chartGrantsWAL struct{ fixtureWAL }

func (w *chartGrantsWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "127.0.0.1" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, ErrUnavailable
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "chart-test-standby"}, nil
}
