// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/store"
)

// Only the namespace chart test supplies this disposable TLS primary. It
// installs the journals from the rendered CNPG SQL references and migrations.
func TestInstalledWALContractsPostgres(t *testing.T) {
	dir := os.Getenv("IORI_CHART_GRANTS_TLS")
	if dir == "" {
		t.Skip("run through test_iori_order_sql_on_postgres")
	}
	port, err := strconv.ParseUint(os.Getenv("IORI_CHART_GRANTS_PORT"), 10, 16)
	if err != nil || port == 0 || !filepath.IsAbs(dir) {
		t.Fatal("isolated chart fixture required")
	}
	const dsn = "host=127.0.0.1 port=%d user=iori_wal_observer dbname=iori sslmode=verify-full sslrootcert=%s sslcert=%s sslkey=%s"
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, fmt.Sprintf(dsn, port, filepath.Join(dir, "ca.crt"), filepath.Join(dir, "iori_wal_observer.crt"), filepath.Join(dir, "iori_wal_observer.key")))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var database uint32
	var originalTimeout string
	if err := conn.QueryRow(ctx, `SELECT oid,current_setting('statement_timeout') FROM pg_catalog.pg_database
		WHERE datname = pg_catalog.current_database() AND datname = 'iori' AND session_user = 'iori_wal_observer'
		AND pg_catalog.inet_server_addr() = '127.0.0.1'::inet AND pg_catalog.current_setting('cluster_name') = 'iori-dl01'
		AND pg_catalog.current_setting('server_version_num')::integer BETWEEN 180000 AND 189999`).Scan(&database, &originalTimeout); err != nil {
		t.Fatal(err)
	}
	var canReadProtectedSchemas bool
	if err := conn.QueryRow(ctx, `SELECT pg_catalog.bool_or(pg_catalog.has_schema_privilege(session_user, n.oid, 'USAGE'))
		FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('iori_openbao_lease','iori_job_plan','iori_job_issuance_native',
			'iori_job_migration','iori_job_pod_native','iori_job_outcome_native','iori_job_ledger')`).
		Scan(&canReadProtectedSchemas); err != nil || canReadProtectedSchemas {
		t.Fatalf("the WAL observer must only read the catalogs: %v", err)
	}
	logins := map[store.DatabaseContract]string{
		store.ContractJobPod:              "iori_job_pod_reader",
		store.ContractJobActivation:       "iori_job_activation",
		store.ContractJobMigration:        "iori_job_migration",
		store.ContractJobOutcome:          "iori_job_outcome_reader",
		store.ContractJobMigrationReader:  "iori_job_migration_reader",
		store.ContractBindingLease:        "iori_db_order_lease",
		store.ContractCLILogin:            "iori_api",
		store.ContractFenceReader:         "iori_workload_fence_reader",
		store.ContractDeploymentAdmission: "iori_workload_fence_reader",
		store.ContractVaultRoute:          "iori_vault_route",
		store.ContractVaultWorkloadGuard:  "iori_vault_workload_guard",
		store.ContractProjectionReader:    "iori_vault_projection_proof",
		store.ContractWorkloadSnapshot:    "iori_workload_readback",
		store.ContractJobReceiptWrite:     "iori_job_issuance",
		store.ContractJobReceiptRead:      "iori_job_issuance_reader",
		store.ContractJobPlan:             "iori_job_plan",
	}
	check := func(grants DatabaseGrants, omit store.DatabaseContract) {
		t.Helper()
		seen := map[store.DatabaseContract]bool{}
		for _, grant := range grants {
			if grant == (DatabaseGrant{}) {
				continue
			}
			name, ok := logins[grant.Contract]
			if !ok || seen[grant.Contract] || grant.Contract == omit || grant.ObservedAt.IsZero() || grant.DatabaseOID != database {
				t.Fatalf("unexpected grant %#v", grant)
			}
			var login uint32
			if err := conn.QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1`, name).Scan(&login); err != nil || grant.LoginOID != login {
				t.Fatalf("expected %s (%d), got %d: %v", name, login, grant.LoginOID, err)
			}
			seen[grant.Contract] = true
		}
		for contract := range logins {
			if contract != omit && !seen[contract] {
				t.Errorf("missing %s", contract)
			}
		}
		var restored string
		if err := conn.QueryRow(ctx, "SHOW statement_timeout").Scan(&restored); err != nil || restored != originalTimeout {
			t.Fatalf("session timeout was not restored: %q, %v", restored, err)
		}
	}
	check(observeDatabaseGrants(ctx, conn), "")
	// A slow statement must not block the other grants or force a reconnect.
	checks := databaseGrantChecks
	slow := checks[1].contract
	var timeout *pgconn.PgError
	checks[1].check = func(ctx context.Context, q store.QueryRower) (uint32, uint32, error) {
		var value int
		err := q.QueryRow(ctx, `SELECT 1 FROM pg_catalog.pg_sleep(1)`).Scan(&value)
		if !errors.As(err, &timeout) || timeout.Code != "57014" {
			t.Errorf("expected statement cancellation, got %v", err)
		}
		return 0, 0, err
	}
	started := time.Now()
	check(observeGrantSet(ctx, conn, checks), slow)
	if timeout == nil || time.Since(started) < catalogStatementTimeout/2 {
		t.Fatal("statement cancellation did not run")
	}
	check(observeDatabaseGrants(ctx, conn), "")
}
