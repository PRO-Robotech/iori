// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

func chartPostgresPort(t *testing.T) string {
	t.Helper()
	port := os.Getenv("IORI_CHART_GRANTS_PORT")
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		t.Fatal("isolated chart fixture port required")
	}
	return port
}

func chartSocketDSN(t *testing.T, login string) string {
	t.Helper()
	dir := os.Getenv("IORI_CHART_GRANTS_SOCKET")
	if !filepath.IsAbs(dir) {
		t.Fatal("isolated chart fixture socket required")
	}
	return "postgres:///iori?" + url.Values{
		"host": {dir}, "port": {chartPostgresPort(t)}, "user": {login}, "sslmode": {"disable"},
	}.Encode()
}

// Apply the embedded migrations with the same role as the CNPG migration job.
func TestInstalledWALMigratePostgres(t *testing.T) {
	if os.Getenv("IORI_CHART_GRANTS_SOCKET") == "" {
		t.Skip("run through test_iori_order_sql_on_postgres")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, chartSocketDSN(t, "iori_migrate"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var fixture bool
	if err := pool.QueryRow(ctx, `SELECT current_database() = 'iori' AND session_user = 'iori_migrate'
		AND pg_catalog.inet_server_addr() IS NULL AND pg_catalog.current_setting('cluster_name') = 'iori-dl01'
		AND pg_catalog.current_setting('server_version_num')::integer BETWEEN 180000 AND 189999`).Scan(&fixture); err != nil || !fixture {
		t.Fatalf("expected isolated chart migration fixture: %v", err)
	}
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
}

// Only the namespace chart test supplies this disposable TLS primary. It
// installs the journals from the rendered CNPG SQL references and migrations.
func TestInstalledWALContractsPostgres(t *testing.T) {
	dir := os.Getenv("IORI_CHART_GRANTS_TLS")
	if dir == "" {
		t.Skip("run through test_iori_order_sql_on_postgres")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("isolated chart fixture required")
	}
	ctx := t.Context()
	port := chartPostgresPort(t)
	connect := func(login string) *pgx.Conn {
		t.Helper()
		dsn := url.URL{Scheme: "postgres", User: url.User(login), Host: "127.0.0.1:" + port, Path: "/iori",
			RawQuery: url.Values{
				"sslmode": {"verify-full"}, "sslrootcert": {filepath.Join(dir, "ca.crt")},
				"sslcert": {filepath.Join(dir, login+".crt")}, "sslkey": {filepath.Join(dir, login+".key")},
			}.Encode(),
		}
		conn, err := pgx.Connect(ctx, dsn.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	conn := connect("iori_wal_observer")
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
		FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('iori','iori_openbao_lease','iori_job_plan','iori_job_issuance_native',
			'iori_job_migration','iori_job_pod_native','iori_job_outcome_native','iori_job_ledger','iori_workload_plan')`).
		Scan(&canReadProtectedSchemas); err != nil || canReadProtectedSchemas {
		t.Fatalf("the WAL observer must lack USAGE on protected schemas: %v", err)
	}
	var narrowReadiness bool
	if err := conn.QueryRow(ctx, `SELECT n.nspowner = 'iori_owner'::regrole AND v.relowner = n.nspowner
		AND v.relkind = 'v'
		AND pg_catalog.has_schema_privilege(n.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(n.oid, 'CREATE, USAGE WITH GRANT OPTION')
		AND pg_catalog.has_table_privilege(v.oid, 'SELECT')
		AND NOT pg_catalog.has_table_privilege(v.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN, SELECT WITH GRANT OPTION')
		AND NOT pg_catalog.has_table_privilege(base.oid, 'SELECT')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member = session_user::regrole OR roleid = session_user::regrole)
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(n.nspacl) WHERE grantee NOT IN (n.nspowner, session_user::regrole))
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(v.relacl) WHERE grantee NOT IN (v.relowner, session_user::regrole))
		AND (SELECT pg_catalog.array_agg(attname::text ORDER BY attnum) FROM pg_catalog.pg_attribute
		     WHERE attrelid = v.oid AND attnum > 0 AND NOT attisdropped) = ARRAY['version','checksum']
		FROM pg_catalog.pg_namespace AS n
		JOIN pg_catalog.pg_class AS v ON v.relnamespace = n.oid AND v.relname = 'schema_migrations'
		JOIN pg_catalog.pg_namespace AS app ON app.nspname = 'iori'
		JOIN pg_catalog.pg_class AS base ON base.relnamespace = app.oid AND base.relname = 'schema_migrations'
		WHERE n.nspname = 'iori_api_readiness'`).Scan(&narrowReadiness); err != nil || !narrowReadiness {
		t.Fatalf("the WAL observer must only read the migration projection: %v", err)
	}
	api := connect("iori_api")
	var apiOID uint32
	if err := api.QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user AND rolname = 'iori_api'
		AND NOT pg_catalog.has_table_privilege(oid, 'iori.schema_migrations', 'SELECT')
		AND NOT pg_catalog.has_schema_privilege(oid, 'iori_api_readiness', 'USAGE')`).Scan(&apiOID); err != nil {
		t.Fatalf("the API login must lack access to migration history: %v", err)
	}
	logins := map[store.DatabaseContract]string{
		store.ContractJobPod:              "iori_job_pod_reader",
		store.ContractJobActivation:       "iori_job_activation",
		store.ContractJobMigration:        "iori_job_migration",
		store.ContractJobOutcome:          "iori_job_outcome_reader",
		store.ContractJobMigrationReader:  "iori_job_migration_reader",
		store.ContractBindingLease:        "iori_db_order_lease",
		store.ContractCLILogin:            "iori_api",
		store.ContractAPIRuntime:          "iori_api",
		store.ContractFenceReader:         "iori_workload_fence_reader",
		store.ContractDeploymentAdmission: "iori_workload_fence_reader",
		store.ContractVaultRoute:          "iori_vault_route",
		store.ContractVaultWorkloadGuard:  "iori_vault_workload_guard",
		store.ContractProjectionReader:    "iori_vault_projection_proof",
		store.ContractWorkloadSnapshot:    "iori_workload_readback",
		store.ContractWorkloadPlan:        "iori_workload_plan",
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
			if name == "iori_api" {
				login = apiOID
			} else if err := conn.QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1`, name).Scan(&login); err != nil {
				t.Fatalf("read role %s: %v", name, err)
			}
			if grant.LoginOID != login {
				t.Fatalf("expected %s (%d), got %d", name, login, grant.LoginOID)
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
	t.Run("slow_optional_statements_preserve_completed_API_publications", func(t *testing.T) {
		checks := databaseGrantChecks
		var attempted int
		for i := 3; i < len(checks); i++ {
			checks[i].check = func(ctx context.Context, q store.QueryRower) (uint32, uint32, error) {
				attempted++
				var value int
				err := q.QueryRow(ctx, `SELECT 1 FROM pg_catalog.pg_sleep(1)`).Scan(&value)
				var canceled *pgconn.PgError
				if !errors.As(err, &canceled) || canceled.Code != "57014" {
					t.Fatalf("server timeout: %v", err)
				}
				return 0, 0, err
			}
		}
		grants := observeGrantSet(ctx, conn, checks[:])
		if attempted == 0 || grants[0].Contract != store.ContractAPIRuntime || grants[1].Contract != store.ContractCLILogin {
			t.Fatalf("lost confirmed primary and CLI grants after %d canceled queries", attempted)
		}
		for _, g := range grants[2:] {
			if g != (DatabaseGrant{}) {
				t.Fatalf("carried over an earlier %s grant", g.Contract)
			}
		}
		check(observeDatabaseGrants(ctx, conn), "")
	})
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
	check(observeGrantSet(ctx, conn, checks[:]), slow)
	if timeout == nil || time.Since(started) < catalogStatementTimeout/2 {
		t.Fatal("statement cancellation did not run")
	}
	check(observeDatabaseGrants(ctx, conn), "")
	admin, err := pgx.Connect(ctx, chartSocketDSN(t, "postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	for _, relation := range []string{"iori_workload_plan.approved_plans", "iori_workload_plan.deployment_pod_admissions"} {
		t.Run(relation, func(t *testing.T) {
			const runtime = "iori_workload_plan_runtime"
			for _, drift := range []struct{ introduce, restore string }{
				{"REVOKE SELECT ON " + relation + " FROM " + runtime, "GRANT SELECT ON " + relation + " TO " + runtime},
				{"GRANT UPDATE (data) ON " + relation + " TO " + runtime, "REVOKE UPDATE (data) ON " + relation + " FROM " + runtime},
			} {
				if _, err := admin.Exec(ctx, drift.introduce); err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
						defer cancel()
						if _, err := admin.Exec(cleanup, drift.restore); err != nil {
							t.Error(err)
						}
					}()
					check(observeDatabaseGrants(ctx, conn), store.ContractWorkloadPlan)
				}()
				check(observeDatabaseGrants(ctx, conn), "")
			}
		})
	}

	var checksum []byte
	if err := admin.QueryRow(ctx, `SELECT m.checksum FROM iori.schema_migrations AS m, pg_catalog.pg_database AS d
		WHERE m.version = 20261221140000 AND d.oid = $1 AND d.datname = current_database()
		AND session_user = 'postgres' AND pg_catalog.inet_server_addr() IS NULL
		AND pg_catalog.current_setting('cluster_name') = 'iori-dl01'`, database).Scan(&checksum); err != nil {
		t.Fatalf("read original migration checksum from chart fixture: %v", err)
	}
	const flipChecksum = `UPDATE iori.schema_migrations
		SET checksum = pg_catalog.set_byte(checksum, 0, pg_catalog.get_byte(checksum, 0) # 1)
		WHERE version = 20261221140000 AND checksum = $1 RETURNING checksum`
	func() {
		var changed []byte
		if err := admin.QueryRow(ctx, flipChecksum, checksum).Scan(&changed); err != nil {
			t.Fatal(err)
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			result, err := admin.Exec(cleanup, `UPDATE iori.schema_migrations SET checksum = $1
				WHERE version = 20261221140000 AND checksum = $2`, checksum, changed)
			if err != nil || result.RowsAffected() != 1 {
				t.Errorf("restore original migration checksum: %v", err)
			}
		}()
		check(observeDatabaseGrants(ctx, conn), store.ContractAPIRuntime)
	}()
	check(observeDatabaseGrants(ctx, conn), "")
}
