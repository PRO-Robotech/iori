// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These tests run the controller observer through a separate management
// session. The API can only submit its authenticated database and login OIDs.
type reservationProbe struct {
	WALAuthority
	observer              *pgxpool.Pool
	login                 string
	databaseOID, loginOID uint32
}

func (p reservationProbe) ForDatabaseContract(contract DatabaseContract, databaseOID, loginOID uint32) WALAuthority {
	if contract != ContractAPIRuntime || databaseOID == 0 || loginOID == 0 {
		return nil
	}
	p.databaseOID, p.loginOID = databaseOID, loginOID
	return p
}

func (p reservationProbe) ReadWALReadiness(ctx context.Context, b WALBoundary) (error, error) {
	db, login, err := ObserveRuntimeLogin(ctx, p.observer, p.observer.Config().ConnConfig.Database, p.login, false)
	reader, ok := p.WALAuthority.(WALReadiness)
	if !ok || err != nil || db != p.databaseOID || login != p.loginOID {
		return ErrWALAuthorityUnavailable, nil
	}
	return reader.ReadWALReadiness(ctx, b)
}

type reservationFixtureWAL struct{}

func (reservationFixtureWAL) Open(_ context.Context, primary Primary) (WALApproval, error) {
	return WALApproval{Generation: 1, Primary: primary, Standby: "fixture"}, nil
}

func (reservationFixtureWAL) Confirm(context.Context, WALApproval, WALBoundary) error { return nil }

func (reservationFixtureWAL) ReadWALReadiness(ctx context.Context, boundary WALBoundary) (error, error) {
	if RequestClassFromContext(ctx) != ReadinessProbeRequest || boundary.InsertLSN == "" || boundary.Primary.Recovery {
		return ErrWALSampleIneligible, nil
	}
	return ctx.Err(), nil
}

type readinessFixtureWAL struct {
	reservationFixtureWAL
	wrongPrimary bool
	rejectSample bool
}

func (w readinessFixtureWAL) ReadWALReadiness(ctx context.Context, boundary WALBoundary) (error, error) {
	if w.rejectSample {
		return ErrWALSampleIneligible, nil
	}
	if w.wrongPrimary {
		return ErrWALAuthorityUnavailable, nil
	}
	return nil, errors.New("standby flush unavailable")
}

func (w readinessFixtureWAL) Open(ctx context.Context, primary Primary) (WALApproval, error) {
	if w.rejectSample {
		return WALApproval{}, ErrWALSampleIneligible
	}
	approval, err := w.reservationFixtureWAL.Open(ctx, primary)
	if w.wrongPrimary {
		approval.Primary.NodeName = "other-primary"
	}
	return approval, err
}

func (readinessFixtureWAL) Confirm(context.Context, WALApproval, WALBoundary) error {
	return errors.New("standby flush unavailable")
}

func TestW2StoreMigrationAndReservationBoundaries(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const adminRole = "iori_dl01_admin"
	const runtimeRole = "iori_w2_store_runtime"
	const database = "iori_w2_store_test"
	ctx := t.Context()
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_w2_store_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_w2_store_test`); err != nil {
			t.Errorf("remove fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("upgrade existing DL01 schema: %v", err)
	}
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("verify both applied migrations: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_w2_store_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_w2_store_runtime`); err != nil {
			t.Errorf("remove fixture runtime role: %v", err)
		}
	})
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_w2_store_runtime`)
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}

	t.Run("readiness_checks_the_runtime_database_without_confirming_a_write", func(t *testing.T) {
		ctx := t.Context()
		probe := func(pool *pgxpool.Pool, wal WALAuthority) *Store {
			trusted, err := RuntimeAuthority(reservationProbe{WALAuthority: wal, observer: admin, login: runtimeRole}, nil)
			if err != nil {
				t.Fatal(err)
			}
			return &Store{pool: pool, authority: trusted}
		}
		repo := probe(runtime, reservationFixtureWAL{})
		checkDatabase := func(ctx context.Context, repo *Store) error {
			database, _ := repo.CheckReadiness(ctx, nil)
			return database
		}
		if database, durability := repo.CheckReadiness(ctx, nil); database != nil || durability != nil {
			t.Fatalf("serving migrated database and confirmed WAL boundary failed check: database=%v, durability=%v", database, durability)
		}
		// An authority that only exposes transaction operations must never
		// be used as a readiness fallback.
		writeOnly := &Store{pool: runtime, authority: struct{ WALAuthority }{reservationFixtureWAL{}}}
		if err := checkDatabase(ctx, writeOnly); !errors.Is(err, ErrWALAuthorityUnavailable) {
			t.Fatalf("missing readiness publication caused a synthetic WAL check: %v", err)
		}
		unconfirmed := probe(runtime, readinessFixtureWAL{})
		if database, durability := unconfirmed.CheckReadiness(ctx, nil); database != nil || !errors.Is(durability, ErrWALAuthorityUnavailable) {
			t.Fatalf("readiness misclassified an unconfirmed WAL boundary: database=%v, durability=%v", database, durability)
		}
		if err := checkDatabase(ctx, probe(admin, reservationFixtureWAL{})); err == nil {
			t.Fatal("database readiness accepted the migration login")
		}
		t.Run("rejects_a_runtime_login_that_can_assume_an_rls_bypass_role", func(t *testing.T) {
			reservationFixtureExec(t, cluster, `CREATE ROLE iori_w2_rls_bypass NOLOGIN BYPASSRLS`)
			t.Cleanup(func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, err := cluster.Exec(cleanup, `DROP ROLE iori_w2_rls_bypass`); err != nil {
					t.Errorf("remove elevated test role: %v", err)
				}
			})
			reservationFixtureExec(t, cluster, `GRANT iori_w2_rls_bypass TO iori_w2_store_runtime WITH INHERIT FALSE, SET TRUE`)
			if err := checkDatabase(t.Context(), repo); err == nil {
				t.Fatal("database readiness accepted an assumable RLS bypass role")
			}
		})
		fenced := probe(runtime, readinessFixtureWAL{wrongPrimary: true})
		if err := checkDatabase(ctx, fenced); !errors.Is(err, ErrWALAuthorityUnavailable) {
			t.Fatalf("database readiness accepted a different primary: %v", err)
		}
		ineligible := probe(runtime, readinessFixtureWAL{rejectSample: true})
		if err := checkDatabase(ctx, ineligible); !errors.Is(err, ErrWALSampleIneligible) ||
			!errors.Is(err, ErrWALUnavailable) || errors.Is(err, ErrWALAuthorityUnavailable) {
			t.Fatalf("readiness misclassified an ineligible local sample: %v", err)
		}
		_, err := runtime.Exec(ctx, `UPDATE iori.schema_migrations SET checksum = checksum`)
		assertReservationSQLState(t, err, "42501")

		latest := migrations[len(migrations)-1]
		checksum := sha256.Sum256([]byte(latest.sql))
		_, err = admin.Exec(ctx, `UPDATE iori.schema_migrations SET checksum = $2 WHERE version = $1`, latest.version, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		if err := checkDatabase(ctx, repo); err == nil {
			t.Fatal("database readiness accepted a mismatched checksum")
		}
		_, err = admin.Exec(ctx, `UPDATE iori.schema_migrations SET checksum = $2 WHERE version = $1`, latest.version, checksum[:])
		if err != nil {
			t.Fatal(err)
		}
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := latest.run(ctx, tx, true); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM iori.schema_migrations WHERE version = $1`, latest.version); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := checkDatabase(ctx, repo); err == nil {
			t.Fatal("database readiness accepted an incomplete migration history")
		}
		if err := Migrate(ctx, admin); err != nil {
			t.Fatalf("restore test migration: %v", err)
		}
		if err := checkDatabase(ctx, repo); err != nil {
			t.Fatalf("database readiness stayed closed after migration: %v", err)
		}
		next := latest.version + 1
		_, err = admin.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1, $2)`, next, checksum[:])
		if err != nil {
			t.Fatal(err)
		}
		if err := checkDatabase(ctx, repo); err != nil {
			t.Fatalf("database readiness interrupted rollout with its required schema present: %v", err)
		}
		if err := Migrate(ctx, admin); err == nil {
			t.Fatal("migrator accepted an unknown migration")
		}
		if _, err := admin.Exec(ctx, `DELETE FROM iori.schema_migrations WHERE version = $1`, next); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("legacy_environment_and_receipt_survive_upgrade", func(t *testing.T) {
		env, err := repo.GetEnvironment(t.Context(), "legacy-environment")
		if err != nil || !env.Confirmed || env.Creator != nil || env.Address.ProjectID != "legacy-project" {
			t.Fatalf("legacy environment changed during upgrade: %+v, %v", env, err)
		}
		receipt, err := repo.GetReceipt(t.Context(), "legacy-operation")
		if err != nil || receipt == nil || receipt.RPC != ReplaceSpecRPC || receipt.Result != ResultSaved ||
			receipt.Revision != 1 || receipt.OwnerAccountID != env.Address.AccountID {
			t.Fatalf("legacy receipt changed during upgrade: %+v, %v", receipt, err)
		}
	})

	t.Run("replace_replay_rejects_same_subject_from_another_account", func(t *testing.T) {
		address := Address{
			AccountID: "fixture-account", ProjectID: "legacy-project",
			ApplicationID: "legacy-app", EnvironmentID: "legacy-environment",
		}
		const subject, key, foreignAccount = "legacy-user", "legacy-key", "foreign-account"
		receipt, err := repo.FindReceipt(t.Context(), address, subject, key, foreignAccount)
		if receipt != nil || !errors.Is(err, ErrNotFound) {
			t.Fatalf("early lookup exposed another account's receipt: %+v (%v)", receipt, err)
		}
		receipt, err = repo.Replace(t.Context(), ReplaceRequest{
			Address: address, SubjectID: subject, Key: key, OwnerAccountID: foreignAccount,
		}, func(*Snapshot, *Receipt) (Decision, error) {
			t.Fatal("another account reached the replay callback")
			return Decision{}, nil
		})
		if receipt != nil || !errors.Is(err, ErrNotFound) {
			t.Fatalf("locked lookup exposed another account's receipt: %+v (%v)", receipt, err)
		}
	})

	t.Run("audit_failure_rolls_back_entire_reservation", func(t *testing.T) {
		request := fixtureReservation("rollback-project", "rollback-app", "rollback-env", "rollback")
		request.RequestID = ""
		if _, err := repo.ReserveApplication(t.Context(), request); err == nil {
			t.Fatal("reservation accepted without an audit request ID")
		}
		app, appErr := repo.GetApplication(t.Context(), request.Address.ApplicationID)
		env, envErr := repo.GetEnvironment(t.Context(), request.Address.EnvironmentID)
		receipt, receiptErr := repo.GetReceipt(t.Context(), request.OperationID)
		if !errors.Is(appErr, ErrNotFound) || !errors.Is(envErr, ErrNotFound) || receiptErr != nil || receipt != nil {
			t.Fatalf("incomplete transaction became visible: app=%+v (%v), env=%+v (%v), receipt=%+v (%v)",
				app, appErr, env, envErr, receipt, receiptErr)
		}
		request.RequestID = "valid-retry"
		request.OwnerAccountID = "actor-account"
		receipt, err := repo.ReserveApplication(t.Context(), request)
		if err != nil || receipt == nil || receipt.OwnerAccountID != request.OwnerAccountID {
			t.Fatalf("rolled-back reservation was not recreated for its exact owner: %+v (%v)", receipt, err)
		}
		scope, err := repo.LocateReceipt(t.Context(), request.OperationID)
		if err != nil || scope == nil || scope.OwnerAccountID != request.OwnerAccountID || scope.Address != request.Address {
			t.Fatalf("operation lookup lost its distinct owner or target account: %+v (%v)", scope, err)
		}
		request.OwnerAccountID = request.Address.AccountID
		receipt, err = repo.ReserveApplication(t.Context(), request)
		if receipt != nil || !errors.Is(err, ErrNotFound) {
			t.Fatalf("reservation replay exposed another account's receipt: %+v (%v)", receipt, err)
		}
	})

	t.Run("app_quota_serialized_at_500", func(t *testing.T) {
		reservationFixtureExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name)
			SELECT 'fixture-account', 'app-quota-project', 'quota-app-' || n, 'seed-' || n FROM generate_series(1,499) n`)
		raceReservations(t, repo.ReserveApplication,
			fixtureReservation("app-quota-project", "last-app-1", "last-app-env-1", "last-app-one"),
			fixtureReservation("app-quota-project", "last-app-2", "last-app-env-2", "last-app-two"))
		assertReservationCount(t, admin, 500, `SELECT count(*) FROM iori.applications WHERE project_id = 'app-quota-project'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.environments WHERE project_id = 'app-quota-project'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.operation_receipts WHERE project_id = 'app-quota-project'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.audit_events WHERE project_id = 'app-quota-project'`)
	})

	t.Run("env_quota_serialized_at_100", func(t *testing.T) {
		reservationFixtureExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
			VALUES ('fixture-account', 'env-quota-project', 'env-quota-app', 'seed-app', true)`)
		reservationFixtureExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name)
			SELECT 'fixture-account', 'env-quota-project', 'env-quota-app', 'quota-env-' || n, 'seed-' || n FROM generate_series(1,99) n`)
		raceReservations(t, repo.ReserveEnvironment,
			fixtureReservation("env-quota-project", "env-quota-app", "last-env-1", "last-env-one"),
			fixtureReservation("env-quota-project", "env-quota-app", "last-env-2", "last-env-two"))
		assertReservationCount(t, admin, 100, `SELECT count(*) FROM iori.environments WHERE project_id = 'env-quota-project'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.operation_receipts WHERE project_id = 'env-quota-project'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.audit_events WHERE project_id = 'env-quota-project'`)
	})

	t.Run("foreign_tenant_insert_cannot_observe_quota_or_set_registration", func(t *testing.T) {
		for _, project := range []string{"app-quota-project", "empty-foreign-project"} {
			t.Run(project, func(t *testing.T) {
				tx, err := runtime.Begin(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(t.Context()) }()
				if _, err := tx.Exec(t.Context(), `SELECT set_config('iori.account_id','fixture-account',true),
					set_config('iori.project_id','runtime-scope',true)`); err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(t.Context(), `INSERT INTO iori.applications
					(account_id, project_id, application_id, name, creator_id, creator_kind, creator_client_id)
					VALUES ('fixture-account', $1, 'foreign-app', 'foreign-app', 'foreign-user', 'user', 'client')`, project)
				assertReservationSQLState(t, err, "42501")
			})
		}
		_, err := runtime.Exec(t.Context(), `UPDATE iori.applications SET confirmed = true`)
		assertReservationSQLState(t, err, "42501")
	})

	t.Run("runtime_fixed_snapshot_cannot_write_reservations", func(t *testing.T) {
		for _, query := range []struct{ name, insert string }{
			{"application", `INSERT INTO iori.applications
				(account_id, project_id, application_id, name, creator_id, creator_kind, creator_client_id)
				VALUES ('fixture-account', 'env-quota-project', 'snapshot-app', 'snapshot-app', 'user', 'user', 'client')`},
			{"environment", `INSERT INTO iori.environments
				(account_id, project_id, application_id, environment_id, name, creator_id, creator_kind, creator_client_id)
				VALUES ('fixture-account', 'env-quota-project', 'env-quota-app', 'snapshot-env', 'snapshot-env', 'user', 'user', 'client')`},
		} {
			t.Run(query.name, func(t *testing.T) {
				tx, err := runtime.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(t.Context()) }()
				if _, err := tx.Exec(t.Context(), `SELECT set_config('iori.account_id','fixture-account',true),
					set_config('iori.project_id','env-quota-project',true)`); err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(t.Context(), query.insert)
				assertReservationSQLState(t, err, "25000")
			})
		}
	})

	t.Run("full_rollback_with_existing_w2_receipts", func(t *testing.T) {
		if err := Rollback(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		var absent bool
		if err := admin.QueryRow(t.Context(), `SELECT to_regnamespace('iori') IS NULL`).Scan(&absent); err != nil || !absent {
			t.Fatalf("Iori schema remains after rollback: %v", err)
		}
	})
}

func reservationFixturePool(t *testing.T, socket, user, db string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.Host, config.ConnConfig.Port = socket, 5432
	config.ConnConfig.User, config.ConnConfig.Database = user, db
	config.ConnConfig.Password = ""
	config.ConnConfig.Fallbacks = nil
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func reservationFixtureExec(t *testing.T, pool *pgxpool.Pool, sql string) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
}

func seedDL01ReservationFixture(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	baseline := migrations[0]
	if err := baseline.run(ctx, tx, false); err != nil {
		t.Fatal(err)
	}
	checksum := sha256.Sum256([]byte(baseline.sql))
	if _, err := tx.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1, $2)`, baseline.version, checksum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-app',true);
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment','legacy-environment',true);
		INSERT INTO iori.spec_revisions (account_id, project_id, application_id, environment_id, revision,
			normalization_version, created_at, digest, spec, component_fingerprints)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment',1,1,now(),'sha256:' || repeat('a',64),'{}','{}');
		INSERT INTO iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id,
			idempotency_key, subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at, result, revision)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment','legacy-operation',
				'legacy-key','legacy-user','user','legacy-client','kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec',
				'public',decode(repeat('00',32),'hex'),1,now(),'saved',1);
		INSERT INTO iori.audit_events (account_id, project_id, application_id, environment_id, operation_id, request_id)
			VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment','legacy-operation','legacy-request');`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func fixtureReservation(project, app, env, key string) ReservationRequest {
	hash := sha256.Sum256([]byte(key))
	return ReservationRequest{
		Address:         Address{AccountID: "fixture-account", ProjectID: project, ApplicationID: app, EnvironmentID: env},
		ApplicationName: app, EnvironmentName: env, SubjectID: "fixture-user", SubjectKind: "user", ClientID: "fixture-client",
		Key: key, OperationID: "operation-" + key, RequestID: "request-" + key, RequestHash: hash[:], RuleVersion: 1,
	}
}

// writeHistoricalReservation creates a fresh reservation on the schema before
// registration recovery. It uses the runtime transaction and receipt writer
// that also record the audit row. Today's idempotency read requires the later
// recovery_profile column.
func writeHistoricalReservation(t *testing.T, repo *Store, request ReservationRequest, rpc string) Receipt {
	t.Helper()
	if request.RecoveryProfile != "" || (rpc != CreateApplicationRPC && rpc != CreateEnvironmentRPC) {
		t.Fatal("invalid historical reservation fixture")
	}
	ctx := t.Context()
	receipt := Receipt{
		Address: request.Address, ID: request.OperationID, Key: request.Key, RPC: rpc, Result: ResultReserved,
		SubjectID: request.SubjectID, SubjectKind: request.SubjectKind, ClientID: request.ClientID,
		RequestHash: request.RequestHash, RuleVersion: request.RuleVersion,
		OwnerAccountID: receiptOwnerAccount(request.Address, request.OwnerAccountID),
	}
	err := repo.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockReservationParent(ctx, tx, request.Address, rpc); err != nil {
			return false, err
		}
		at, err := databaseCommitTime(ctx, tx)
		if err != nil {
			return false, err
		}
		if rpc == CreateApplicationRPC {
			if err := insertApplication(ctx, tx, request, at); err != nil {
				return false, err
			}
		}
		if err := insertEnvironment(ctx, tx, request, at); err != nil {
			return false, err
		}
		receipt.CommittedAt = at
		return true, writeReceipt(ctx, tx, receipt, request.RequestID, nil)
	})
	if err != nil {
		t.Fatalf("write reservation on the historical schema: %v", err)
	}
	return receipt
}

func raceReservations(t *testing.T, reserve func(context.Context, ReservationRequest) (*Receipt, error), first, second ReservationRequest) {
	t.Helper()
	start := make(chan struct{})
	outcomes := make(chan error, 2)
	for _, request := range []ReservationRequest{first, second} {
		go func() {
			<-start
			_, err := reserve(t.Context(), request)
			outcomes <- err
		}()
	}
	close(start)
	var saved, limited int
	for range 2 {
		err := <-outcomes
		switch {
		case err == nil:
			saved++
		case errors.Is(err, ErrResourceLimit):
			limited++
		default:
			t.Errorf("unexpected reservation outcome: %v", err)
		}
	}
	if saved != 1 || limited != 1 {
		t.Fatalf("want one reservation and one quota outcome, got saved=%d limited=%d", saved, limited)
	}
}

func assertReservationCount(t *testing.T, admin *pgxpool.Pool, want int, query string) {
	t.Helper()
	var got int
	if err := admin.QueryRow(t.Context(), query).Scan(&got); err != nil || got != want {
		t.Fatalf("%s: want %d, got %d (%v)", query, want, got, err)
	}
}

func hasSQLState(err error, code string) bool {
	return code != "" && pgfault.Classify(err).SQLState == code
}

func assertReservationSQLState(t *testing.T, err error, code string) {
	t.Helper()
	if !hasSQLState(err, code) {
		t.Fatalf("want PostgreSQL SQLSTATE %s, got %v", code, err)
	}
}
