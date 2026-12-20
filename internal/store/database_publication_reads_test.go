// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestDatabasePublicationReadsPostgres(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, database = "iori_dl01_admin", "iori_database_publication_read_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+database)
	reservationFixtureExec(t, cluster, "CREATE ROLE iori_api LOGIN NOSUPERUSER NOBYPASSRLS")
	reservationFixtureExec(t, cluster, "CREATE ROLE iori_db_order_scope_registrar LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE iori_api, iori_db_order_scope_registrar"} {
			if _, err := cluster.Exec(clean, query); err != nil {
				t.Errorf("clean up publication read fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, admin, "GRANT iori_runtime TO iori_api")
	api := reservationFixturePool(t, socket, "iori_api", database)
	if err := CheckDatabasePublicationReadStorage(ctx, api); err != nil {
		t.Fatal(err)
	}
	wal := reservationFixtureWAL{}
	address := Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	seedEnrollmentWitnessAssignment(t, admin, api, wal, address)
	const installation = "installed-iori"
	generation, holder := uuid.NewString(), uuid.NewString()
	packet := func(ttl time.Duration) DatabasePublicationRead {
		t.Helper()
		now := time.Now().UTC()
		item := DatabasePublicationRead{InstallationID: installation, Address: address, Nonce: uuid.NewString(),
			EnrollmentGeneration: generation, AssignmentGeneration: 1, Revision: 1, WALGeneration: 1, RequestedAt: now, Deadline: now.Add(ttl)}
		raw, err := json.Marshal(map[string]any{"version": 1, "nonce": item.Nonce, "startedAt": now, "deadline": item.Deadline,
			"key": map[string]any{"Scope": map[string]any{"InstallationID": installation, "Address": address}, "RequestID": "primary"}})
		if err != nil {
			t.Fatal(err)
		}
		item.Request = raw
		return item
	}
	lock := func(context.Context, pgx.Tx) error { return nil }
	intent := packet(2 * time.Second)
	for range 2 {
		if err := SubmitDatabasePublicationRead(ctx, api, wal, intent, lock); err != nil {
			t.Fatal(err)
		}
	}
	forged := intent
	forged.Request = append(bytes.Clone(intent.Request), ' ')
	if err := SubmitDatabasePublicationRead(ctx, api, wal, forged, lock); !errors.Is(err, ErrDatabasePublicationReadConflict) {
		t.Fatalf("rebound the same nonce: %v", err)
	}
	if item, err := ClaimDatabasePublicationRead(ctx, api, unavailableWitnessAck{}, installation, address, holder); item != nil || err == nil {
		t.Fatalf("claim was disclosed before its WAL boundary: %v", err)
	}
	api.Close()
	api = reservationFixturePool(t, socket, "iori_api", database)
	if item, err := ClaimDatabasePublicationRead(ctx, api, wal, installation, address, uuid.NewString()); item != nil || err != nil {
		t.Fatalf("replacement holder recovered claimed work: %v", err)
	}
	claim, err := ClaimDatabasePublicationRead(ctx, api, wal, installation, address, holder)
	if err != nil || claim == nil || claim.Holder != holder || !bytes.Equal(claim.Request, intent.Request) {
		t.Fatalf("lost claim was not recoverable by the holder: %v", err)
	}
	claim.Result = []byte(`{"writerSessionId":"` + holder + `"}`)
	claim.ResultUntil = claim.Deadline
	wrong := *claim
	wrong.Holder = uuid.NewString()
	if err := CompleteDatabasePublicationRead(ctx, api, wal, wrong, lock); !errors.Is(err, ErrDatabasePublicationReadConflict) {
		t.Fatalf("unexpected completion identity result: %v", err)
	}
	if err := CompleteDatabasePublicationRead(ctx, api, unavailableWitnessAck{}, *claim, lock); err == nil {
		t.Fatal("completion skipped WAL confirmation")
	}
	if err := CompleteDatabasePublicationRead(ctx, api, wal, *claim, lock); err != nil {
		t.Fatalf("exact completion retry: %v", err)
	}
	read := func(scope Address, wal WALAuthority, want bool) {
		t.Helper()
		found, err := ReadDatabasePublicationRead(ctx, api, wal, installation, scope, intent.Nonce)
		if err != nil || (found != nil) != want || (found != nil && !bytes.Equal(found.Result, claim.Result)) {
			t.Fatalf("unexpected scoped result: found=%t want=%t error=%v", found != nil, want, err)
		}
	}
	read(address, wal, true)
	_, err = admin.Exec(ctx, `INSERT INTO iori.database_enrollment_witnesses
		(installation_id, account_id, project_id, application_id, environment_id, enrollment_generation, assignment_generation, revision,
		 receipt_digest, report_nonce, observed_at, state, witness)
		VALUES ($1,$2,$3,$4,$5,$6,1,1,decode(repeat('01',32),'hex'),$7,clock_timestamp(),'revoked',decode('01','hex'))`,
		installation, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, generation, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	read(address, wal, false)
	if err := CompleteDatabasePublicationRead(ctx, api, wal, *claim, lock); !errors.Is(err, ErrDatabasePublicationReadConflict) {
		t.Fatalf("enrollment revocation still acknowledged the result: %v", err)
	}
	reservationFixtureExec(t, admin, "DELETE FROM iori.database_enrollment_witnesses")
	read(address, wal, true)
	other := address
	other.EnvironmentID = "ien-00000000000000002"
	read(other, wal, false)
	if found, err := ReadDatabasePublicationRead(ctx, api, readinessFixtureWAL{rejectSample: true}, installation, address, intent.Nonce); found != nil || err == nil {
		t.Fatalf("completed result bypassed WAL verification: %v", err)
	}
	revoked := packet(2 * time.Second)
	if err := SubmitDatabasePublicationRead(ctx, api, wal, revoked, lock); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, admin, "UPDATE iori.assignment_heads SET active_generation = NULL")
	read(address, wal, false)
	if item, err := ClaimDatabasePublicationRead(ctx, api, wal, installation, address, holder); item != nil || err != nil {
		t.Fatalf("revocation still exposed pending work: %v", err)
	}
	if err := CompleteDatabasePublicationRead(ctx, api, wal, *claim, lock); !errors.Is(err, ErrDatabasePublicationReadConflict) {
		t.Fatalf("revocation still acknowledged a completed result: %v", err)
	}
	reservationFixtureExec(t, admin, "UPDATE iori.assignment_heads SET active_generation = 1")
	short := packet(120 * time.Millisecond)
	if err := SubmitDatabasePublicationRead(ctx, api, wal, short, lock); err != nil {
		t.Fatal(err)
	}
	<-time.After(time.Until(short.Deadline) + time.Millisecond)
	if found, err := ReadDatabasePublicationRead(ctx, api, wal, installation, address, short.Nonce); found != nil || err != nil {
		t.Fatalf("expired request remained readable: %v", err)
	}
	registrar := reservationFixturePool(t, socket, "iori_db_order_scope_registrar", database)
	_, err = registrar.Exec(ctx, "SELECT iori.read_database_publication_read('','','','','',NULL,1)")
	assertReservationSQLState(t, err, "42501")
	_, err = api.Exec(ctx, "SELECT * FROM iori.database_publication_reads")
	assertReservationSQLState(t, err, "42501")
}
