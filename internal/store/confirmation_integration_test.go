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

	"github.com/google/uuid"
)

func TestW2StoreConfirmationBoundaries(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_w2_store_confirm_runtime", "iori_w2_confirm_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_w2_confirm_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_w2_confirm_test`); err != nil {
			t.Errorf("remove fixture database: %v", err)
		}
	})
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_w2_store_confirm_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_w2_store_confirm_runtime`); err != nil {
			t.Errorf("remove fixture runtime role: %v", err)
		}
	})
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_w2_store_confirm_runtime`)
	admin := reservationFixturePool(t, socket, adminRole, database)
	beforeAudit, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = beforeAudit.Rollback(ctx) }()
	for _, migration := range migrations {
		if migration.version >= 20261128040000 {
			break
		}
		if err := migration.run(ctx, beforeAudit, false); err != nil {
			t.Fatal(err)
		}
		checksum := sha256.Sum256([]byte(migration.sql))
		if _, err := beforeAudit.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1,$2)`, migration.version, checksum[:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := beforeAudit.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	reservation := fixtureReservation("confirm-project", "confirm-app", "confirm-env", "reserve-confirm")
	reserved, err := repo.ReserveApplication(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	appAddress := reserved.Address
	appAddress.EnvironmentID = ""
	app := confirmationFixtureRequest(appAddress, ConfirmApplicationRPC, "confirm-app")
	env := confirmationFixtureRequest(reserved.Address, ConfirmEnvironmentRPC, "confirm-env")
	appProof := confirmationFixtureProof("01234567-89ab-4def-8123-000000000001", "application")
	envProof := confirmationFixtureProof("01234567-89ab-4def-8123-000000000002", "environment")
	allow := func(proof ProofBinding) func(Registration, *Receipt) (ProofBinding, error) {
		return func(_ Registration, receipt *Receipt) (ProofBinding, error) {
			if receipt != nil {
				return ProofBinding{}, nil
			}
			return proof, nil
		}
	}

	t.Run("exact_reservation_and_unconfirmed_parent", func(t *testing.T) {
		row, err := repo.GetRegistration(t.Context(), env.RPC, env.Address.EnvironmentID)
		if err != nil || row.Address != env.Address || row.Confirmed || row.ParentConfirmed ||
			!row.CreatedAt.Equal(reserved.CommittedAt) || row.Creator == nil || row.Creator.SubjectID != reservation.SubjectID {
			t.Fatalf("wrong reservation metadata: %+v, %v", row, err)
		}
		if _, err := repo.ConfirmRegistration(t.Context(), env, allow(envProof)); !errors.Is(err, ErrRegistrationParentUnconfirmed) {
			t.Fatalf("confirm before parent: %v", err)
		}
	})

	t.Run("audit_failure_rolls_back_binding_flag_and_receipt", func(t *testing.T) {
		attempt := app
		attempt.RequestID = ""
		badAuditProof := appProof
		badAuditProof.PayloadDigest = sha256.Sum256([]byte("discarded attempt"))
		_, err := repo.ConfirmRegistration(t.Context(), attempt, allow(badAuditProof))
		assertReservationSQLState(t, err, "23514")
		row, err := repo.GetRegistration(t.Context(), app.RPC, app.Address.ApplicationID)
		if err != nil || row.Confirmed {
			t.Fatalf("application confirmation escaped rollback: %+v, %v", row, err)
		}
		receipt, err := repo.GetReceipt(t.Context(), attempt.OperationID)
		if err != nil || receipt != nil {
			t.Fatalf("receipt escaped rollback: %+v, %v", receipt, err)
		}
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.registration_proofs`)
	})

	t.Run("application_receipt_and_locked_exact_replay", func(t *testing.T) {
		if existing, err := repo.FindConfirmationReceipt(t.Context(), app); err != nil || existing != nil {
			t.Fatalf("fresh lookup: %+v, %v", existing, err)
		}
		first, err := repo.ConfirmRegistration(t.Context(), app, allow(appProof))
		if err != nil || first == nil || first.Result != ResultConfirmed || first.Address != appAddress {
			t.Fatalf("confirm application: %+v, %v", first, err)
		}
		lookedUp, err := repo.GetReceipt(t.Context(), app.OperationID)
		if err != nil || lookedUp == nil || lookedUp.Address != appAddress || lookedUp.ID != first.ID {
			t.Fatalf("read application receipt: %+v, %v", lookedUp, err)
		}
		late := app
		late.OperationID, late.RequestID = "late-operation", "late-request"
		replayed, err := repo.ConfirmRegistration(t.Context(), late, func(row Registration, existing *Receipt) (ProofBinding, error) {
			if existing == nil || !row.Confirmed {
				return ProofBinding{}, errors.New("stale preflight proof expired")
			}
			return ProofBinding{}, nil
		})
		if err != nil || replayed == nil || replayed.ID != first.ID || replayed.Result != first.Result ||
			!replayed.CommittedAt.Equal(first.CommittedAt) {
			t.Fatalf("locked replay: %+v, %v", replayed, err)
		}
		foreign := app
		foreign.OwnerAccountID = "foreign-account"
		if receipt, err := repo.FindConfirmationReceipt(t.Context(), foreign); !errors.Is(err, ErrNotFound) || receipt != nil {
			t.Fatalf("foreign owner found a receipt: %+v, %v", receipt, err)
		}
		changed := app
		changed.RequestHash = env.RequestHash
		if receipt, err := repo.FindConfirmationReceipt(t.Context(), changed); !errors.Is(err, ErrIdempotencyConflict) || receipt != nil {
			t.Fatalf("changed request found a receipt: %+v, %v", receipt, err)
		}
	})

	t.Run("proof_binding_and_environment_confirmation_race", func(t *testing.T) {
		other := envProof
		other.JTI = appProof.JTI
		if _, err := repo.ConfirmRegistration(t.Context(), env, allow(other)); !errors.Is(err, ErrProofConflict) {
			t.Fatalf("reused JTI with different claims: %v", err)
		}
		row, err := repo.GetRegistration(t.Context(), env.RPC, env.Address.EnvironmentID)
		if err != nil || row.Confirmed || !row.ParentConfirmed {
			t.Fatalf("invalid proof changed environment: %+v, %v", row, err)
		}
		second := confirmationFixtureRequest(env.Address, env.RPC, "confirm-env-again")
		start := make(chan struct{})
		type outcome struct {
			receipt *Receipt
			err     error
		}
		outcomes := make(chan outcome, 2)
		for _, request := range []ConfirmationRequest{env, second} {
			go func() {
				<-start
				receipt, err := repo.ConfirmRegistration(t.Context(), request, allow(envProof))
				outcomes <- outcome{receipt: receipt, err: err}
			}()
		}
		close(start)
		results := make(map[string]int)
		for range 2 {
			got := <-outcomes
			if got.err != nil || got.receipt == nil || got.receipt.Address != env.Address {
				t.Fatalf("confirm environment: %+v, %v", got.receipt, got.err)
			}
			results[got.receipt.Result]++
		}
		if results[ResultConfirmed] != 1 || results[ResultAlreadyConfirmed] != 1 {
			t.Fatalf("serialized confirmations: %v", results)
		}
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.registration_proofs`)
		assertReservationCount(t, admin, 4, `SELECT count(*) FROM iori.audit_events`)
	})

	t.Run("runtime_has_no_direct_confirmation_or_proof_writes", func(t *testing.T) {
		_, err := runtime.Exec(t.Context(), `UPDATE iori.applications SET confirmed = true`)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(t.Context(), `UPDATE iori.environments SET confirmed = true`)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(t.Context(), `DELETE FROM iori.registration_proofs`)
		assertReservationSQLState(t, err, "42501")
	})
	t.Run("audit_migration_backfills_preexisting_reservation_and_confirmation", func(t *testing.T) {
		if err := Migrate(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		read := func() []AuditEvent {
			t.Helper()
			events, err := repo.ListAuditEvents(t.Context(), env.Address, nil, 10)
			if err != nil || len(events) != 3 {
				t.Fatalf("audit upgrade did not preserve three environment events: %+v (%v)", events, err)
			}
			return events
		}
		first, second := read(), read()
		results := make(map[string]int)
		for i, event := range first {
			id, err := uuid.Parse(event.ID)
			receipt, receiptErr := repo.GetReceipt(t.Context(), event.OperationID)
			if err != nil || id.Version() != 4 || event.ID != second[i].ID || event.Address != env.Address || event.Revision != nil ||
				receiptErr != nil || receipt == nil || !receipt.CommittedAt.Equal(event.EventAt) || receipt.Result != event.Result ||
				event.OperationID == app.OperationID || (event.RPC != CreateApplicationRPC && event.RPC != ConfirmEnvironmentRPC) {
				t.Fatalf("upgraded audit row changed or exposed an unrelated operation: %+v (%v, %v)", event, err, receiptErr)
			}
			results[event.Result]++
		}
		if results[ResultReserved] != 1 || results[ResultConfirmed] != 1 || results[ResultAlreadyConfirmed] != 1 {
			t.Fatalf("upgraded audit changed outcomes: %v", results)
		}
		assertReservationCount(t, runtime, 0, `SELECT count(event_id) FROM iori.audit_events`)
	})

	if err := Rollback(ctx, admin); err != nil {
		t.Fatal(err)
	}
}

func confirmationFixtureRequest(address Address, rpc, key string) ConfirmationRequest {
	hash := sha256.Sum256([]byte(key))
	return ConfirmationRequest{
		Address: address, RPC: rpc, SubjectID: "service_account:fixture-provisioner", SubjectKind: "service_account",
		ClientID: "fixture-client", OwnerAccountID: "provisioner-account", Key: key, OperationID: "operation-" + key,
		RequestID: "request-" + key, RequestHash: hash[:], RuleVersion: 1,
	}
}

func confirmationFixtureProof(jti, payload string) ProofBinding {
	return ProofBinding{Issuer: "fixture-issuer", Type: "iori-registration+jwt", JTI: jti, PayloadDigest: sha256.Sum256([]byte(payload))}
}
