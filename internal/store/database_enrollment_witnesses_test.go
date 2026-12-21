// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDatabaseEnrollmentWitnessesPostgres(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, database = "iori_dl01_admin", "iori_database_enrollment_witness_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+database)
	reservationFixtureExec(t, cluster, "CREATE ROLE iori_api LOGIN NOSUPERUSER NOBYPASSRLS")
	reservationFixtureExec(t, cluster, "CREATE ROLE iori_db_order_scope_directory LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS")
	reservationFixtureExec(t, cluster, "CREATE ROLE iori_db_order_scope_registrar LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE iori_api, iori_db_order_scope_registrar, iori_db_order_scope_directory"} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up enrollment witness fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, admin, `GRANT iori_runtime TO iori_api;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_scope_registrar;
		CREATE SCHEMA witness_test;
		GRANT USAGE ON SCHEMA witness_test TO iori_api;
		CREATE FUNCTION witness_test.pair() RETURNS boolean LANGUAGE sql AS $$ SELECT true $$;
		REVOKE ALL ON FUNCTION witness_test.pair() FROM PUBLIC;
		GRANT EXECUTE ON FUNCTION witness_test.pair() TO iori_api`)
	reservationFixtureExec(t, admin, "GRANT CONNECT ON DATABASE "+database+" TO iori_db_order_scope_directory")
	t.Run("controller observes only catalog grants", func(t *testing.T) {
		checker := reservationFixturePool(t, socket, "iori_db_order_scope_directory", database)
		var access bool
		if err := checker.QueryRow(ctx, `SELECT pg_catalog.has_schema_privilege(current_user,'iori','USAGE')
			OR pg_catalog.has_schema_privilege(current_user,'iori_database_enrollment','USAGE')`).Scan(&access); err != nil || access {
			t.Fatalf("expected an observer without access to application schemas: %v", err)
		}
		if err := ConfirmDatabaseAPIGrants(ctx, checker); err != nil {
			t.Fatal(err)
		}
		for _, signature := range []string{
			"iori.submit_database_enrollment_witness(iori.database_enrollment_witnesses,timestamptz)",
			"iori_database_enrollment.read_witness(text,text,text,text,text,uuid)",
			"iori.record_database_publication_activation(iori.database_publication_activations,boolean)",
			"iori.submit_database_binding_control(iori.database_binding_control)",
			"iori.complete_database_publication_read(text,text,text,text,text,uuid,uuid,numeric,bytea,bytea,timestamptz)",
		} {
			reservationFixtureExec(t, admin, "REVOKE EXECUTE ON FUNCTION "+signature+" FROM iori_api")
			if err := ConfirmDatabaseAPIGrants(ctx, checker); err == nil {
				t.Fatalf("controller kept the database offer after losing %s", signature)
			}
			reservationFixtureExec(t, admin, "GRANT EXECUTE ON FUNCTION "+signature+" TO iori_api")
			if err := ConfirmDatabaseAPIGrants(ctx, checker); err != nil {
				t.Fatalf("controller did not recover after restoring %s: %v", signature, err)
			}
		}
	})
	api := reservationFixturePool(t, socket, "iori_api", database)
	reader := reservationFixturePool(t, socket, "iori_api", database)
	address := Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	wal := reservationFixtureWAL{}
	seedEnrollmentWitnessAssignment(t, admin, api, wal, address)
	const installation = "installed-iori"
	generation := uuid.NewString()
	newWitness := func(available bool) DatabaseEnrollmentWitness {
		t.Helper()
		witness := DatabaseEnrollmentWitness{InstallationID: installation, Address: address, EnrollmentGeneration: generation,
			AssignmentGeneration: 1, Revision: 1, ReceiptSHA256: sha256.Sum256([]byte("public receipt")), Nonce: uuid.NewString(),
			ObservedAt: time.Now().UTC().Truncate(time.Microsecond), SubmitUntil: time.Now().Add(2 * time.Second),
			WALGeneration: 1, Available: available}
		var err error
		witness.Payload, err = json.Marshal(map[string]any{"observedAt": witness.ObservedAt, "available": available,
			"reportNonce": witness.Nonce, "receiptSha256": witness.ReceiptSHA256})
		if err != nil {
			t.Fatal(err)
		}
		return witness
	}
	lock := func(ctx context.Context, tx pgx.Tx) error {
		var current bool
		if err := tx.QueryRow(ctx, "SELECT witness_test.pair()").Scan(&current); err != nil {
			return err
		}
		if !current {
			return ErrDatabaseEnrollmentWitnessConflict
		}
		return nil
	}
	submit := func(w DatabaseEnrollmentWitness) error {
		return SubmitDatabaseEnrollmentWitness(ctx, api, wal, w, lock)
	}
	read := func(installation, generation string, want []byte) {
		t.Helper()
		got, err := ReadDatabaseEnrollmentWitness(ctx, reader, wal, installation, address, generation)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected enrollment witness, found=%t, want=%t, err=%v", got != nil, want != nil, err)
		}
	}
	assertConflict := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrDatabaseEnrollmentWitnessConflict) {
			t.Fatalf("expected enrollment witness conflict, got %v", err)
		}
	}
	read(installation, generation, nil)
	original := newWitness(true)
	forged := original
	forged.Revision++
	assertConflict(submit(forged))
	if err := submit(original); err != nil {
		t.Fatal(err)
	}
	if err := submit(original); err != nil {
		t.Fatalf("retry of an accepted witness: %v", err)
	}
	read(installation, generation, original.Payload)
	reader.Close()
	reader = reservationFixturePool(t, socket, "iori_api", database)
	read(installation, generation, original.Payload)
	read("other-install", generation, nil)
	read(installation, uuid.NewString(), nil)
	if got, err := ReadDatabaseEnrollmentWitness(ctx, reader, readinessFixtureWAL{rejectSample: true}, installation, address, generation); got != nil || err == nil {
		t.Fatalf("unconfirmed WAL returned a witness: %v", err)
	}
	forged = newWitness(true)
	forged.ReceiptSHA256[0] ^= 1
	assertConflict(submit(forged))
	revocation := newWitness(false)
	if err := submit(revocation); err != nil {
		t.Fatal(err)
	}
	read(installation, generation, nil)
	assertConflict(submit(original))
	recovered := newWitness(true)
	if err := submit(recovered); err != nil {
		t.Fatal(err)
	}
	assertConflict(submit(revocation))
	read(installation, generation, recovered.Payload)
	unacknowledged := newWitness(true)
	if err := SubmitDatabaseEnrollmentWitness(ctx, api, unavailableWitnessAck{}, unacknowledged, lock); err == nil {
		t.Fatal("an unconfirmed write received a success response")
	}
	read(installation, generation, unacknowledged.Payload)
	if err := submit(unacknowledged); err != nil {
		t.Fatalf("the caller could not retry after losing the WAL response: %v", err)
	}
	expired := newWitness(true)
	expired.SubmitUntil = expired.ObservedAt
	assertConflict(submit(expired))
	reservationFixtureExec(t, admin, "UPDATE iori.database_enrollment_witnesses SET observed_at = clock_timestamp() - interval '16 seconds'")
	read(installation, generation, nil)
	if err := submit(newWitness(true)); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, admin, "UPDATE iori.assignment_heads SET active_generation = NULL")
	read(installation, generation, nil)
	assertConflict(submit(newWitness(true)))

	for _, check := range []struct{ role, query string }{
		{"iori_api", "SELECT * FROM iori.database_enrollment_witnesses"},
		{"iori_api", "DELETE FROM iori.database_enrollment_witnesses"},
		{"iori_db_order_scope_registrar", "SELECT * FROM iori.database_enrollment_witnesses"},
		{"iori_db_order_scope_registrar", "SELECT iori.submit_database_enrollment_witness(NULL,NULL)"},
		{"iori_db_order_scope_registrar", "SELECT iori_database_enrollment.read_witness('','','','','',NULL)"},
	} {
		pool := reservationFixturePool(t, socket, check.role, database)
		_, err := pool.Exec(ctx, check.query)
		assertReservationSQLState(t, err, "42501")
	}
}

type unavailableWitnessAck struct{ reservationFixtureWAL }

func (unavailableWitnessAck) Confirm(context.Context, WALApproval, WALBoundary) error {
	return ErrWALUnavailable
}

func seedEnrollmentWitnessAssignment(t *testing.T, admin, api *pgxpool.Pool, wal WALAuthority, address Address) {
	t.Helper()
	const seed = `WITH app AS (
		INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'witness-app',true) RETURNING 1
	), env AS (
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		SELECT $1,$2,$3,$4,'witness-environment',true FROM app RETURNING 1
	), spec AS (
		INSERT INTO iori.spec_revisions (account_id, project_id, application_id, environment_id, revision,
			normalization_version, created_at, digest, spec, component_fingerprints)
		SELECT $1,$2,$3,$4,1,4,clock_timestamp(),$5,
			'{"schemaVersion":"2","databaseRequests":[{"id":"primary","class":"postgres-small"}]}','{}' FROM env RETURNING 1
	)
	INSERT INTO iori.spec_heads (account_id, project_id, application_id, environment_id, revision)
	SELECT $1,$2,$3,$4,1 FROM spec`
	if _, err := admin.Exec(t.Context(), seed, append(address.args(), "sha256:"+strings.Repeat("a", 64))...); err != nil {
		t.Fatal(err)
	}
	repo, err := New(api, wal)
	if err != nil {
		t.Fatal(err)
	}
	request := assignmentFixtureRequest(address, "controller", "witness-assignment", 0)
	request.ExpectedRevision = 1
	if _, err := repo.RequestAssignment(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	const activate = `WITH applied AS (
		INSERT INTO iori.assignment_activations (account_id, project_id, application_id, environment_id, generation, activated_at, base_revision, evidence)
		VALUES ($1,$2,$3,$4,1,date_trunc('second',clock_timestamp()),1,'{"fixture":true}') RETURNING 1
	)
	UPDATE iori.assignment_heads SET active_generation = 1 FROM applied
	WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`
	if _, err := admin.Exec(t.Context(), activate, address.args()...); err != nil {
		t.Fatal(err)
	}
}
