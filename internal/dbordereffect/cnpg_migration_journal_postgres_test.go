// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

type migrationFixtureWAL struct {
	observer store.QueryRower
	writer   atomic.Pointer[store.WALScope]
	reader   atomic.Pointer[store.WALScope]
	opens    atomic.Uint64
	confirms atomic.Uint64
	reject   atomic.Bool
}

func (a *migrationFixtureWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	a.opens.Add(1)
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("expected isolated PostgreSQL primary")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "migration-fixture-standby"}, nil
}

func (a *migrationFixtureWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	a.confirms.Add(1)
	if a.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("fixture WAL confirmation unavailable")
	}
	return nil
}

func migrationJournalDatabase(t *testing.T) (*pgxpool.Pool, *pgxpool.Config, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL 18 fixture")
	}
	ctx := t.Context()
	config := func(user, db string) *pgxpool.Config {
		t.Helper()
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, user, db))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxConns = 1
		return cfg
	}
	connect := func(db string) *pgxpool.Pool {
		t.Helper()
		pool, err := pgxpool.NewWithConfig(ctx, config("iori_dl01_admin", db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := connect("postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name')='iori-dl01'
        AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
        AND inet_server_addr() IS NULL AND current_user='iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated fixture required: %v", err)
	}
	if _, err := cluster.Exec(ctx, "CREATE DATABASE iori"); err != nil {
		t.Fatal(err)
	}
	// A DL01 run can already have applied the API migrations to postgres.
	// Use the same migration and its shared group-role checks in this fixture.
	createdRoles := false
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := cluster.Exec(clean, "DROP DATABASE iori"); err != nil {
			t.Errorf("clean up migration database: %v", err)
			return
		}
		if createdRoles {
			if _, err := cluster.Exec(clean, `DROP ROLE iori_api, iori_job_migration_neighbor, iori_db_order_scope_directory,
				iori_job_migration, iori_job_migration_reader, iori_job_migration_owner,
				iori_job_migration_runtime, iori_job_migration_read`); err != nil {
				t.Errorf("clean up migration roles: %v", err)
			}
		}
	})
	admin := connect("iori")
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	_, err := admin.Exec(ctx, `
        REVOKE ALL ON DATABASE iori FROM public;
        CREATE ROLE iori_api LOGIN IN ROLE iori_runtime;
        CREATE ROLE iori_job_migration_neighbor LOGIN IN ROLE iori_runtime;
        CREATE ROLE iori_db_order_scope_directory LOGIN NOINHERIT;
        CREATE ROLE iori_job_migration_owner NOLOGIN;
        CREATE ROLE iori_job_migration_runtime NOLOGIN;
        CREATE ROLE iori_job_migration_read NOLOGIN;
        CREATE ROLE iori_job_migration LOGIN IN ROLE iori_job_migration_runtime;
        CREATE ROLE iori_job_migration_reader LOGIN IN ROLE iori_job_migration_read;
        GRANT CONNECT ON DATABASE iori TO iori_runtime, iori_job_migration_runtime, iori_job_migration_read, iori_db_order_scope_directory;
        GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_runtime;
    `, pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		t.Fatal(err)
	}
	createdRoles = true
	contract := cnpgMigrationJournalFixtureSQL(t)
	if _, err := admin.Exec(ctx, contract, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	return admin, config("iori_job_migration", "iori"), config("iori_job_migration_reader", "iori")
}

func cnpgMigrationJournalFixtureSQL(t *testing.T) string {
	t.Helper()
	if path := os.Getenv("IORI_CNPG_MIGRATION_RENDERED_SQL"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	parts := []string{
		"20261220070000_job_migration_leases.sql",
		"20261220191000_job_migration_network.sql",
		"20261220234000_job_migration_api_readback.sql",
		"20261220234100_job_migration_job_observations.sql",
		"20261220234200_job_migration_broker_work.sql",
	}
	transaction := regexp.MustCompile(`(?m)^(BEGIN|COMMIT);[ \t]*\r?$`)
	sql := `BEGIN;
        SET LOCAL search_path = pg_catalog, pg_temp;
        GRANT CREATE ON DATABASE iori TO iori_job_migration_owner;
        SET LOCAL ROLE iori_job_migration_owner;
    `
	for _, name := range parts {
		data, err := os.ReadFile("../../deploy/postgresql/" + name)
		if err != nil {
			t.Fatal(err)
		}
		sql += transaction.ReplaceAllString(string(data), "")
	}
	return sql + `RESET ROLE;
        REVOKE CREATE ON DATABASE iori FROM iori_job_migration_owner;
        GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_migration_runtime, iori_job_migration_read;
        COMMIT;`
}

func openMigrationFixturePool(t *testing.T, base *pgxpool.Config, user string) *pgxpool.Pool {
	t.Helper()
	config := base.Copy()
	config.ConnConfig.User = user
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func checkCNPGMigrationAPILeaseFixture(t *testing.T, admin, observer *pgxpool.Pool, base *pgxpool.Config, wal *migrationFixtureWAL, request CNPGMigrationLeaseRequest) {
	t.Helper()
	ctx := t.Context()
	api := openMigrationFixturePool(t, base, "iori_api")
	neighbor := openMigrationFixturePool(t, base, "iori_job_migration_neighbor")
	if err := store.ConfirmMigrationAPIGrants(ctx, observer); err != nil {
		t.Fatal("controller could not confirm the API lease contract", err)
	}
	read, err := NewCNPGMigrationAPILeaseReader(ctx, api, wal)
	if err != nil {
		t.Fatal("API exact lease readback is unavailable after bootstrap", err)
	}
	record, err := read(ctx, request)
	if err != nil || record.Request != request || record.Phase != CNPGMigrationRetired || record.Version != 4 || record.LoginOID != 71 {
		t.Fatal("API did not confirm the exact retired lease", err)
	}
	for _, key := range []string{"pod", "job", "deadline", "decision"} {
		candidate := request
		switch key {
		case "pod":
			candidate.Key.PodUID = uid(970)
		case "job":
			candidate.Key.JobUID = uid(971)
		case "deadline":
			candidate.ExpiresAt = candidate.ExpiresAt.Add(time.Second)
		case "decision":
			candidate.Key.DecisionID = uid(972)
		}
		if got, err := read(ctx, candidate); got.Valid() || !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("API lease readback accepted unmatched %s: %v", key, err)
		}
	}
	wal.reject.Store(true)
	if got, err := read(ctx, request); got.Valid() || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("API published an unconfirmed lease", err)
	}
	wal.reject.Store(false)
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCNPGMigrationAPILeaseReader(ctx, neighbor, wal); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("neighbor login was admitted through the API pool", err)
	}
	var version int64
	const readSQL = `SELECT lease_version FROM iori_job_migration_api.read_lease($1::jsonb)`
	if err := neighbor.QueryRow(ctx, readSQL, raw).Scan(&version); pgfault.Classify(err).SQLState != "42501" {
		t.Fatal("API reads widened the runtime group's access", err)
	}
	if _, err := admin.Exec(ctx, `GRANT USAGE ON SCHEMA iori_job_migration_api TO iori_job_migration_neighbor;
        GRANT EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) TO iori_job_migration_neighbor`, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	if err := neighbor.QueryRow(ctx, readSQL, raw).Scan(&version); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("a different runtime member could read the API's exact request", err)
	}
	if _, err := admin.Exec(ctx, `REVOKE USAGE ON SCHEMA iori_job_migration_api FROM iori_job_migration_neighbor;
        REVOKE EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) FROM iori_job_migration_neighbor`, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		pool *pgxpool.Pool
		sql  string
	}{
		{api, `SELECT lease_version FROM iori_job_migration.read_lease($1::jsonb)`},
		{api, `SELECT version FROM iori_job_migration.leases WHERE request = $1::jsonb`},
		{openMigrationFixturePool(t, base, "iori_job_migration_reader"), `SELECT lease_version FROM iori_job_migration_api.read_lease($1::jsonb)`},
	} {
		if err := check.pool.QueryRow(ctx, check.sql, raw).Scan(&version); pgfault.Classify(err).SQLState != "42501" {
			t.Fatal("API readback changed permissions on an adjacent lane", err)
		}
	}
	const updateDeadline = `UPDATE iori_job_migration.leases SET expires_at = $1 WHERE decision_id = $2::uuid`
	if _, err := admin.Exec(ctx, updateDeadline, request.ExpiresAt.Add(time.Second), request.Key.DecisionID); err != nil {
		t.Fatal(err)
	}
	if got, err := read(ctx, request); got.Valid() || !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("unchanged lease request masked a different stored deadline: %v", err)
	}
	if _, err := admin.Exec(ctx, updateDeadline, request.ExpiresAt, request.Key.DecisionID); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ apply, restore string }{
		{"REVOKE USAGE ON SCHEMA iori_job_migration_api FROM iori_api",
			"GRANT USAGE ON SCHEMA iori_job_migration_api TO iori_api"},
		{"REVOKE EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) FROM iori_api",
			"GRANT EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) TO iori_api"},
		{"GRANT EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) TO PUBLIC",
			"REVOKE EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) FROM PUBLIC"},
		{"ALTER FUNCTION iori_job_migration_api.read_lease(jsonb) SET search_path TO pg_catalog",
			"ALTER FUNCTION iori_job_migration_api.read_lease(jsonb) SET search_path TO pg_catalog, pg_temp"},
		{"ALTER FUNCTION iori_job_migration_api.read_lease(jsonb) OWNER TO iori_dl01_admin",
			"ALTER FUNCTION iori_job_migration_api.read_lease(jsonb) OWNER TO iori_job_migration_owner"},
	} {
		if _, err := admin.Exec(ctx, change.apply); err != nil {
			t.Fatal(err)
		}
		if err := store.ConfirmMigrationAPIGrants(ctx, observer); !errors.Is(err, store.ErrWALUnavailable) {
			t.Fatalf("controller accepted lease contract drift after %q: %v", change.apply, err)
		}
		if _, err := NewCNPGMigrationAPILeaseReader(ctx, api, wal); err != nil {
			t.Fatalf("constructor queried the lease contract after %q: %v", change.apply, err)
		}
		if got, err := read(ctx, request); got.Valid() || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("an existing API connection accepted contract drift: %v", err)
		}
		if _, err := admin.Exec(ctx, change.restore); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.ConfirmMigrationAPIGrants(ctx, observer); err != nil {
		t.Fatal("controller could not confirm the restored API lease contract", err)
	}
}

func TestCNPGMigrationLeaseJournalPostgres(t *testing.T) {
	admin, writeCfg, readCfg := migrationJournalDatabase(t)
	ctx := t.Context()
	observer := openMigrationFixturePool(t, writeCfg, "iori_db_order_scope_directory")
	var hasMigrationUsage bool
	const migrationUsage = `SELECT EXISTS (
		SELECT FROM pg_catalog.pg_namespace
		WHERE nspname IN ('iori_job_migration', 'iori_job_migration_api', 'iori_job_migration_observation', 'iori_job_migration_access', 'iori_job_migration_broker', 'iori_job_migration_holder_stage')
		  AND pg_catalog.has_schema_privilege(current_user, oid, 'USAGE'))`
	if err := observer.QueryRow(ctx, migrationUsage).Scan(&hasMigrationUsage); err != nil || hasMigrationUsage {
		t.Fatal("controller fixture must have no access to the migration schemas", err)
	}
	wal := &migrationFixtureWAL{observer: observer}
	if bad, err := OpenCNPGMigrationLeasePostgres(ctx, readCfg, wal); bad != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("writer accepted reader login: %v", err)
	}
	if bad, err := OpenCNPGMigrationLeaseReaderPostgres(ctx, writeCfg, wal); bad != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("reader accepted writer login: %v", err)
	}
	w, err := OpenCNPGMigrationLeasePostgres(ctx, writeCfg, wal)
	if err != nil {
		t.Fatal("open writer", err)
	}
	t.Cleanup(w.Close)
	r, err := OpenCNPGMigrationLeaseReaderPostgres(ctx, readCfg, wal)
	if err != nil {
		t.Fatal("open reader", err)
	}
	t.Cleanup(r.Close)
	if wal.opens.Load() != 0 || wal.confirms.Load() != 0 {
		t.Fatal("opening the journal pools requested a WAL approval")
	}
	target := newCNPGMigrationFixture(t).approval.Target
	request := func(n int) CNPGMigrationLeaseRequest {
		t.Helper()
		job := target.Job.Key
		job.RunKey = fmt.Sprintf("migration.%d", n)
		q := CNPGMigrationLeaseRequest{
			Key: CNPGMigrationLeaseKey{Database: target.Database, DecisionID: uid(n), ApprovalDigest: domainDigest("approval", []byte(job.RunKey)), LeaseDigest: domainDigest("lease", []byte(job.RunKey)), JobUID: uid(n + 1000), PodUID: uid(n + 2000), Login: cnpgMigrationLogin(job, target.Database.Resources)},
			Job: job, ExpiresAt: time.Now().UTC().Add(2 * time.Minute).Truncate(time.Microsecond)}
		if !q.Valid() {
			t.Fatal("invalid test request")
		}
		return q
	}
	check := func(got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	denied, unavailable := dborderowner.ErrDenied, dborderowner.ErrUnavailable
	q := request(300)
	if got, err := w.Reserve(ctx, q); got.Valid() || !errors.Is(err, unavailable) {
		t.Fatal("writer accepted an operation without a publication", err)
	}
	writeScope, err := wal.publish(ctx, store.ContractJobMigration)
	check(err, nil)
	if got, err := r.ReadLease(ctx, q); got.Valid() || !errors.Is(err, unavailable) {
		t.Fatal("reader accepted the writer's publication", err)
	}
	readScope, err := wal.publish(ctx, store.ContractJobMigrationReader)
	check(err, nil)
	if writeScope.DatabaseOID != readScope.DatabaseOID || writeScope.LoginOID == readScope.LoginOID {
		t.Fatalf("migration publications did not identify two dedicated logins in the same database: %+v, %+v", writeScope, readScope)
	}
	if _, err := r.ReadLease(ctx, q); !errors.Is(err, denied) {
		t.Fatal("unreserved lease", err)
	}
	wal.reject.Store(true)
	if got, err := w.Reserve(ctx, q); got.Valid() || !errors.Is(err, unavailable) {
		t.Fatal("lost WAL", err)
	}
	wal.reject.Store(false)
	reserved, err := w.Reserve(ctx, q)
	check(err, nil)
	if reserved.Phase != CNPGMigrationReserved || reserved.Version != 1 || reserved.LoginOID != 0 || wal.confirms.Load() != 2 {
		t.Fatal("unconfirmed reserve replay")
	}
	if got, err := r.ReadLease(ctx, q); err != nil || got != reserved {
		t.Fatal("read reservation", err)
	}
	wal.reject.Store(true)
	if got, err := r.ReadLease(ctx, q); got.Valid() || !errors.Is(err, unavailable) {
		t.Fatal("reader published unconfirmed state", err)
	}
	wal.reject.Store(false)
	changed, otherID, otherLogin := q, q, request(301)
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Second)
	otherID.Key.DecisionID = uid(302)
	otherLogin.Key.DecisionID = q.Key.DecisionID
	for _, bad := range []CNPGMigrationLeaseRequest{changed, otherID, otherLogin} {
		if !bad.Valid() {
			t.Fatal("expected valid alternate coordinates")
		}
		_, err = w.Reserve(ctx, bad)
		check(err, denied)
		_, err = w.BeginRevoke(ctx, bad)
		check(err, denied)
		_, err = r.ReadLease(ctx, bad)
		check(err, denied)
	}
	stale := reserved
	stale.Version++
	_, err = w.ConfirmIssued(ctx, stale, 71)
	check(err, denied)
	issued, err := w.ConfirmIssued(ctx, reserved, 71)
	check(err, nil)
	if issued.Phase != CNPGMigrationIssued || issued.Version != 2 || issued.LoginOID != 71 {
		t.Fatal("issue state")
	}
	if got, err := w.ConfirmIssued(ctx, reserved, 71); err != nil || got != issued {
		t.Fatal("issue replay", err)
	}
	if got, err := w.ConfirmIssued(ctx, issued, 71); err != nil || got != issued {
		t.Fatal("issue confirmation", err)
	}
	_, err = w.ConfirmIssued(ctx, reserved, 72)
	check(err, denied)
	if got, err := r.ReadLease(ctx, q); err != nil || got != issued {
		t.Fatal("read issued", err)
	}
	closing, err := w.BeginRevoke(ctx, q)
	check(err, nil)
	if closing.Phase != CNPGMigrationClosing || closing.Version != 3 || closing.LoginOID != 71 {
		t.Fatal("close state")
	}
	_, err = w.Reserve(ctx, q)
	check(err, denied)
	_, err = w.ConfirmIssued(ctx, issued, 71)
	check(err, denied)
	if rows, err := w.FindRevocable(ctx, 1); err != nil || len(rows) != 1 || rows[0] != q {
		t.Fatal("closing scan", err)
	}
	stale = closing
	stale.LoginOID++
	check(w.FinishRevoke(ctx, stale), denied)
	check(w.FinishRevoke(ctx, closing), nil)
	check(w.FinishRevoke(ctx, closing), nil)
	if got, err := r.ReadLease(ctx, q); err != nil || got.Phase != CNPGMigrationRetired || got.Version != 4 || got.LoginOID != 71 {
		t.Fatal("retired read", err)
	}
	t.Run("central API can only confirm a complete lease", func(t *testing.T) {
		checkCNPGMigrationAPILeaseFixture(t, admin, observer, writeCfg, wal, q)
	})
	t.Run("central Job witness follows the exact lease and WAL generation", func(t *testing.T) {
		checkMigrationJobObservationFixture(t, admin, observer, writeCfg, wal, w, request(947))
	})
	t.Run("broker intent survives delivery retry and closes before drain", func(t *testing.T) {
		checkMigrationBrokerWorkFixture(t, admin, observer, writeCfg, wal, w, request(948))
	})
	_, err = w.Reserve(ctx, q)
	check(err, denied)
	early := request(303)
	fence, err := w.BeginRevoke(ctx, early)
	check(err, nil)
	if fence.LoginOID != 0 || fence.Phase != CNPGMigrationClosing || fence.Version != 1 {
		t.Fatal("initial fence")
	}
	_, err = w.Reserve(ctx, early)
	check(err, denied)
	check(w.FinishRevoke(ctx, fence), nil)
	if rows, err := w.FindRevocable(ctx, 32); err != nil || len(rows) != 0 {
		t.Fatal("retired scan", err)
	}
	for _, limit := range []int{0, 33} {
		_, err = w.FindRevocable(ctx, limit)
		check(err, denied)
	}
	for _, span := range []time.Duration{-time.Minute, 6 * time.Minute} {
		expired := request(304)
		expired.ExpiresAt = time.Now().UTC().Add(span).Truncate(time.Microsecond)
		_, err = w.Reserve(ctx, expired)
		check(err, denied)
	}

	t.Run("network intent and SQL issue are an exact atomic handoff", func(t *testing.T) {
		q := request(310)
		build := func(q CNPGMigrationLeaseRequest, attempt, podUID string) json.RawMessage {
			raw, err := json.Marshal(map[string]any{
				"Lease": q, "AttemptID": attempt, "Witness": map[string]any{
					"Run": map[string]string{"JobUID": q.Key.JobUID}, "Pod": map[string]string{"pod_uid": podUID},
					"Selection": map[string]string{"decisionId": q.Key.DecisionID, "approvalDigest": q.Key.ApprovalDigest},
				}, "Prepare": map[string]any{"Digest": q.Key.LeaseDigest, "RecordedAt": time.Now().UTC()},
			})
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		checkIntent := func(journal *CNPGMigrationLeasePostgres, decision, attempt string, want error) {
			t.Helper()
			got, err := journal.ReadNetworkIntent(ctx, decision)
			if want != nil {
				if got != nil || !errors.Is(err, want) {
					t.Fatalf("read intent %s returned %d bytes and %v, want nil and %v", decision, len(got), err, want)
				}
				return
			}
			var saved struct {
				Lease     CNPGMigrationLeaseRequest
				AttemptID string
			}
			if err != nil || json.Unmarshal(got, &saved) != nil || saved.Lease.Key.DecisionID != decision || saved.AttemptID != attempt {
				t.Fatalf("read intent %s did not return its exact durable receipt: %v", decision, err)
			}
		}
		reserved, err := w.Reserve(ctx, q)
		check(err, nil)
		checkIntent(w, q.Key.DecisionID, "", denied)
		_, err = w.ConfirmIssuedWithNetworkIntent(ctx, reserved, 73, build(q, uid(311), uid(312)))
		check(err, denied)
		if got, err := r.ReadLease(ctx, q); err != nil || got != reserved {
			t.Fatal("a substituted Pod committed the issued phase", err)
		}
		if rows, err := w.ListNetworkIntents(ctx, "", 1); err != nil || len(rows) != 0 {
			t.Fatal("an unissued lease exposed a network intent", err)
		}
		first := uid(313)
		wal.reject.Store(true)
		_, err = w.ConfirmIssuedWithNetworkIntent(ctx, reserved, 73, build(q, first, q.Key.PodUID))
		check(err, unavailable)
		_, err = w.ListNetworkIntents(ctx, "", 1)
		check(err, unavailable)
		checkIntent(w, q.Key.DecisionID, "", unavailable)
		wal.reject.Store(false)
		reopened, err := OpenCNPGMigrationLeasePostgres(ctx, writeCfg, wal)
		check(err, nil)
		defer reopened.Close()
		issued, err := reopened.ConfirmIssuedWithNetworkIntent(ctx, reserved, 73, build(q, uid(314), q.Key.PodUID))
		check(err, nil)
		if issued.Phase != CNPGMigrationIssued || issued.Version != 2 || issued.LoginOID != 73 {
			t.Fatal("exact retry failed to recover issuance")
		}
		rows, err := reopened.ListNetworkIntents(ctx, "", 1)
		if err != nil || len(rows) != 1 || rows[0].DecisionID != q.Key.DecisionID {
			t.Fatal("new controller could not read the exact committed intent", err)
		}
		var saved struct{ AttemptID string }
		if err := json.Unmarshal(rows[0].Intent, &saved); err != nil || saved.AttemptID != first {
			t.Fatal("retry changed the first durable Prepare receipt", err)
		}
		if rows, err := reopened.ListNetworkIntents(ctx, q.Key.DecisionID, 1); err != nil || len(rows) != 0 {
			t.Fatal("an exclusive cursor repeated the issued lease", err)
		}
		checkIntent(reopened, q.Key.DecisionID, first, nil)
		checkIntent(reopened, uid(315), "", denied)
		const readIntent = `SELECT intent FROM iori_job_migration.network_intent($1::text::uuid)`
		const readTable = `SELECT network_intent FROM iori_job_migration.leases WHERE decision_id=$1::text::uuid`
		for _, failure := range []struct {
			pool  *pgxpool.Pool
			query string
		}{{r.journal.pool, readIntent}, {reopened.pool, readTable}} {
			if err := failure.pool.QueryRow(ctx, failure.query, q.Key.DecisionID).Scan(new(json.RawMessage)); pgfault.Classify(err).SQLState != "42501" {
				t.Fatalf("expected an insufficient privilege error: %v", err)
			}
		}
		other := request(316)
		otherReserved, err := reopened.Reserve(ctx, other)
		check(err, nil)
		otherIssued, err := reopened.ConfirmIssued(ctx, otherReserved, 74)
		check(err, nil)
		checkIntent(reopened, other.Key.DecisionID, "", denied)
		otherAttempt := uid(317)
		_, err = reopened.ConfirmIssuedWithNetworkIntent(ctx, otherIssued, 74, build(other, otherAttempt, other.Key.PodUID))
		check(err, nil)
		checkIntent(reopened, other.Key.DecisionID, otherAttempt, nil)
		checkIntent(reopened, q.Key.DecisionID, first, nil)
		otherClosed, err := reopened.BeginRevoke(ctx, other)
		check(err, nil)
		check(reopened.FinishRevoke(ctx, otherClosed), nil)

		closed, err := reopened.BeginRevoke(ctx, q)
		check(err, nil)
		_, err = reopened.ConfirmIssuedWithNetworkIntent(ctx, issued, 73, build(q, first, q.Key.PodUID))
		check(err, denied)
		checkIntent(reopened, q.Key.DecisionID, "", denied)
		if rows, err := reopened.ListNetworkIntents(ctx, "", 1); err != nil || len(rows) != 0 {
			t.Fatal("a closed lease remained available for network reconciliation", err)
		}
		check(reopened.FinishRevoke(ctx, closed), nil)
		checkIntent(reopened, q.Key.DecisionID, "", denied)
	})

	t.Run("row lock cannot extend expiry", func(t *testing.T) {
		q := request(305)
		q.ExpiresAt = time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)
		initial, err := w.Reserve(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT 1 FROM iori_job_migration.leases WHERE decision_id=$1 FOR UPDATE`, q.Key.DecisionID); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { _, err := w.ConfirmIssued(ctx, initial, 72); result <- err }()
		var waiting bool
		for time.Now().Before(q.ExpiresAt) && !waiting {
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks l JOIN pg_stat_activity s ON l.pid=s.pid WHERE NOT l.granted AND s.usename='iori_job_migration')`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if !waiting {
				time.Sleep(time.Millisecond * 10)
			}
		}
		time.Sleep(time.Until(q.ExpiresAt) + time.Millisecond)
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err = <-result; !waiting || !errors.Is(err, denied) {
			t.Fatalf("waiting %v, result %v", waiting, err)
		}
		if got, err := r.ReadLease(ctx, q); err != nil || got != initial {
			t.Fatal("expired issue modified state", err)
		}
		if rows, err := w.FindRevocable(ctx, 1); err != nil || len(rows) != 1 || rows[0] != q {
			t.Fatal("expired scan", err)
		}
		closing, err := w.BeginRevoke(ctx, q)
		if err != nil || w.FinishRevoke(ctx, closing) != nil {
			t.Fatal("expiry cleanup", err)
		}
	})
	for i := 400; i < 433; i++ {
		_, err = w.BeginRevoke(ctx, request(i))
		check(err, nil)
	}
	if rows, err := w.FindRevocable(ctx, 32); err != nil || len(rows) != 32 {
		t.Fatal("batch bound", err)
	}
	for _, query := range []string{`SELECT * FROM iori_job_migration.leases`, `SELECT * FROM iori_job_migration.revocable(1)`,
		`SELECT * FROM iori_job_migration.transition('close','{}',0,0,0)`,
		`SELECT * FROM iori_job_migration.network_intents('00000000-0000-0000-0000-000000000000',1)`,
		`SELECT iori_job_migration.remember_network('{}','{}',1,1)`} {
		if _, err := r.journal.pool.Exec(ctx, query); err == nil {
			t.Fatal("reader acquired excess privileges")
		}
	}
	if _, err := w.pool.Exec(ctx, `SELECT * FROM iori_job_migration.read_lease('{}')`); err == nil {
		t.Fatal("writer used readback")
	}
	t.Run("controller withdraws and restores each journal publication on the same pools", func(t *testing.T) {
		checkMigrationJournalPublications(t, admin, writeCfg, readCfg, wal, w, r, q, writeScope, readScope)
	})
}
