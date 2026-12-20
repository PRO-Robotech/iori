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

func TestDatabasePublicationActivationsPostgres(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, database = "iori_dl01_admin", "iori_database_publication_activation_test"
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
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE iori_api, iori_db_order_scope_registrar"} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up publication activation fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, admin, "GRANT iori_runtime TO iori_api")
	api := reservationFixturePool(t, socket, "iori_api", database)
	if err := CheckDatabasePublicationActivationStorage(ctx, api); err != nil {
		t.Fatal(err)
	}
	wal := reservationFixtureWAL{}
	address := Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	seedEnrollmentWitnessAssignment(t, admin, api, wal, address)
	const installation = "installed-iori"
	writer, generation := uuid.NewString(), uuid.NewString()
	build := func(key, writer string, ttl time.Duration) DatabasePublicationActivation {
		t.Helper()
		now := time.Now().UTC()
		a := DatabasePublicationActivation{InstallationID: installation, RequestID: key, Address: address, EnrollmentGeneration: generation,
			WriterSessionID: writer, AssignmentGeneration: 1, Revision: 1, WALGeneration: 1, ObservedAt: now, ExpiresAt: now.Add(ttl)}
		scope := map[string]any{"InstallationID": installation, "Address": address}
		payload, err := json.Marshal(map[string]any{"Key": map[string]any{"Scope": scope, "RequestID": key},
			"Assignment": map[string]any{"Scope": scope, "WriterSessionID": writer, "EnrollmentGeneration": generation,
				"AssignmentGeneration": a.AssignmentGeneration, "AssignmentRevision": a.Revision, "WALGeneration": a.WALGeneration,
				"ObservedAt": a.ObservedAt, "ValidUntil": a.ExpiresAt}})
		if err != nil {
			t.Fatal(err)
		}
		a.Payload = payload
		return a
	}
	lock := func(context.Context, pgx.Tx) error { return nil }
	record := func(a DatabasePublicationActivation, finish, want bool) {
		t.Helper()
		if completed, err := RecordDatabasePublicationActivation(ctx, api, wal, a, finish, lock); completed != want || err != nil {
			t.Fatalf("activation status %t, want %t, error %v", completed, want, err)
		}
	}
	reject := func(a DatabasePublicationActivation, finish bool) {
		t.Helper()
		if completed, err := RecordDatabasePublicationActivation(ctx, api, wal, a, finish, lock); completed || !errors.Is(err, ErrDatabasePublicationActivationConflict) {
			t.Fatalf("activation was not rejected with a conflict: %t, %v", completed, err)
		}
	}
	read := func(installation, writer string, want []byte) {
		t.Helper()
		if found, err := ReadDatabasePublicationActivation(ctx, api, wal, installation, address, writer); !bytes.Equal(found, want) || err != nil {
			t.Fatalf("activation found %t, want %t, error %v", found != nil, want != nil, err)
		}
	}
	read(installation, writer, nil)
	intent := build("primary", writer, 2*time.Second)
	reject(intent, true)
	forged := intent
	forged.WriterSessionID = uuid.NewString()
	reject(forged, false)
	if done, err := RecordDatabasePublicationActivation(ctx, api, unavailableWitnessAck{}, intent, false, lock); err == nil || done {
		t.Fatal("unconfirmed WAL returned submission success")
	}
	api.Close()
	api = reservationFixturePool(t, socket, "iori_api", database)
	read(installation, writer, intent.Payload)
	read("other-install", writer, nil)
	read(installation, forged.WriterSessionID, nil)
	if found, err := ReadDatabasePublicationActivation(ctx, api, readinessFixtureWAL{rejectSample: true}, installation, address, writer); found != nil || err == nil {
		t.Fatalf("unconfirmed WAL returned executable work: %v", err)
	}
	reject(build("primary", writer, 2*time.Second), true)
	reject(build("primary", writer, 2*time.Second), false)
	record(intent, false, false)
	if done, err := RecordDatabasePublicationActivation(ctx, api, unavailableWitnessAck{}, intent, true, lock); err == nil || done {
		t.Fatal("unconfirmed WAL returned completion success")
	}
	record(intent, false, true)
	record(intent, true, true)
	read(installation, writer, nil)

	short := build("secondary", writer, 250*time.Millisecond)
	record(short, false, false)
	<-time.After(time.Until(short.ExpiresAt) + 5*time.Millisecond)
	read(installation, writer, nil)
	if done, err := RecordDatabasePublicationActivation(ctx, api, wal, short, true, lock); done || err == nil {
		t.Fatal("stale receipt succeeded in an API retry")
	}
	var state *string
	if err := api.QueryRow(ctx, `SELECT iori.record_database_publication_activation(ROW($1::text,$2::text,$3::text,$4::text,$5::text,
		$6::text,$7::uuid,$8::uuid,1,1,1,$9::timestamptz,$10::timestamptz,$11::bytea,false)::iori.database_publication_activations,true)`,
		installation, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, short.RequestID, generation, writer,
		short.ObservedAt.Truncate(time.Microsecond), short.ExpiresAt.Truncate(time.Microsecond), short.Payload).Scan(&state); err != nil || state != nil {
		t.Fatalf("database-side expiry accepted completion: %v, %v", state, err)
	}
	replacement := build("secondary", uuid.NewString(), 2*time.Second)
	record(replacement, false, false)
	read(installation, writer, nil)
	read(installation, replacement.WriterSessionID, replacement.Payload)
	reservationFixtureExec(t, admin, "UPDATE iori.assignment_heads SET active_generation = NULL")
	read(installation, replacement.WriterSessionID, nil)
	reject(replacement, true)
	reject(intent, false)
	registrar := reservationFixturePool(t, socket, "iori_db_order_scope_registrar", database)
	for _, query := range []string{"SELECT iori.record_database_publication_activation(NULL,false)",
		"SELECT iori.read_database_publication_activation('','','','','',NULL,1)"} {
		_, err := registrar.Exec(ctx, query)
		assertReservationSQLState(t, err, "42501")
	}
	for _, query := range []string{"SELECT * FROM iori.database_publication_activations", "DELETE FROM iori.database_publication_activations"} {
		_, err := api.Exec(ctx, query)
		assertReservationSQLState(t, err, "42501")
	}
}
