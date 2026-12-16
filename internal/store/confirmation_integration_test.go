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
	"github.com/jackc/pgx/v5"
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

	t.Run("native_confirmation_pins_microseconds_and_creator", func(t *testing.T) {
		ctx := t.Context()
		old, err := repo.GetRegistration(ctx, app.RPC, app.Address.ApplicationID)
		if err != nil || !old.Confirmed || !old.NativeSourceVersion.IsZero() {
			t.Fatalf("legacy confirmation changed after migration: %+v, %v", old, err)
		}
		reservation := fixtureReservation("native-project", "native-app", "native-env", "reserve-native")
		reservation.SubjectID = "user:native-creator"
		if _, err := repo.ReserveApplication(ctx, reservation); err != nil {
			t.Fatal(err)
		}
		nativeRequest := func(address Address, rpc, key string, version time.Time) ConfirmationRequest {
			request := confirmationFixtureRequest(address, rpc, key)
			request.SubjectID, request.SubjectKind, request.ClientID = reservation.SubjectID, reservation.SubjectKind, reservation.ClientID
			request.OwnerAccountID = reservation.Address.AccountID
			request.NativeSourceVersion = version
			return request
		}
		bind := func(version time.Time) func(Registration, *Receipt) (ProofBinding, error) {
			return func(Registration, *Receipt) (ProofBinding, error) {
				return ProofBinding{NativeSourceVersion: version}, nil
			}
		}
		address := reservation.Address
		address.EnvironmentID = ""
		appVersion := time.Date(2026, 12, 15, 12, 1, 2, 123456000, time.UTC)
		envVersion := appVersion.Add(time.Microsecond)
		app := nativeRequest(address, ConfirmApplicationRPC, "native-confirm-app", appVersion)
		env := nativeRequest(reservation.Address, ConfirmEnvironmentRPC, "native-confirm-env", envVersion)

		if _, err := repo.ConfirmRegistration(ctx, env, bind(envVersion)); !errors.Is(err, ErrRegistrationParentUnconfirmed) {
			t.Fatalf("native Environment confirmed before Application: %v", err)
		}
		foreign := app
		foreign.ClientID = "other-client"
		if _, err := repo.ConfirmRegistration(ctx, foreign, bind(appVersion)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("native confirmation attributed to another client: %v", err)
		}
		err = repo.protected(ctx, address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			err := writeNativeConfirmation(ctx, tx, Receipt{
				Address: address, ID: foreign.OperationID, Key: foreign.Key, RPC: foreign.RPC,
				SubjectID: foreign.SubjectID, SubjectKind: foreign.SubjectKind, ClientID: foreign.ClientID,
				RequestHash: foreign.RequestHash, RuleVersion: foreign.RuleVersion, CommittedAt: appVersion,
				Result: ResultConfirmed, OwnerAccountID: foreign.OwnerAccountID,
			}, foreign.RequestID, appVersion)
			return true, err
		})
		assertReservationSQLState(t, err, "23514")
		if _, err := repo.ConfirmRegistration(ctx, app, bind(envVersion)); !errors.Is(err, ErrProofConflict) {
			t.Fatalf("untrusted request version replaced the callback version: %v", err)
		}
		if _, err := repo.ConfirmRegistration(ctx, app, func(Registration, *Receipt) (ProofBinding, error) {
			mixed := appProof
			mixed.NativeSourceVersion = appVersion
			return mixed, nil
		}); !errors.Is(err, ErrProofConflict) {
			t.Fatalf("accepted mixed native and signed evidence: %v", err)
		}
		badAudit := app
		badAudit.RequestID = ""
		_, err = repo.ConfirmRegistration(ctx, badAudit, bind(appVersion))
		assertReservationSQLState(t, err, "23514")
		unconfirmed, err := repo.GetRegistration(ctx, app.RPC, address.ApplicationID)
		if err != nil || unconfirmed.Confirmed || !unconfirmed.NativeSourceVersion.IsZero() {
			t.Fatalf("native version survived audit rollback: %+v, %v", unconfirmed, err)
		}
		if receipt, err := repo.FindConfirmationReceipt(ctx, app); err != nil || receipt != nil {
			t.Fatalf("native receipt survived audit rollback: %+v, %v", receipt, err)
		}

		first, err := repo.ConfirmRegistration(ctx, app, bind(appVersion))
		if err != nil || first == nil || first.Result != ResultConfirmed {
			t.Fatalf("first native confirmation: %+v, %v", first, err)
		}
		retry := app
		retry.OperationID += "-retried"
		replayed, err := repo.ConfirmRegistration(ctx, retry, bind(appVersion))
		if err != nil || replayed == nil || replayed.ID != first.ID || !replayed.CommittedAt.Equal(first.CommittedAt) {
			t.Fatalf("native replay changed receipt: %+v, %v", replayed, err)
		}
		changed := app
		changed.NativeSourceVersion = envVersion
		if _, err := repo.FindConfirmationReceipt(ctx, changed); !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("same key accepted changed native version: %v", err)
		}
		changed = nativeRequest(address, app.RPC, "change-native-pin", envVersion)
		if _, err := repo.ConfirmRegistration(ctx, changed, bind(envVersion)); !errors.Is(err, ErrProofConflict) {
			t.Fatalf("new key changed the first native version: %v", err)
		}
		if _, err := repo.ConfirmRegistration(ctx, env, bind(envVersion)); err != nil {
			t.Fatal(err)
		}
		got, err := repo.GetRegistration(ctx, env.RPC, env.Address.EnvironmentID)
		if err != nil || !got.Confirmed || !got.NativeSourceVersion.Equal(envVersion) {
			t.Fatalf("Environment confirmation lost version precision: %+v, %v", got, err)
		}
		environment, err := repo.GetEnvironment(ctx, env.Address.EnvironmentID)
		if err != nil || !environment.NativeSourceVersion.Equal(envVersion) {
			t.Fatalf("Environment lookup omitted native version: %+v, %v", environment, err)
		}
		projected, err := repo.ReadVaultProjectionEnvironment(ctx, env.Address)
		if err != nil || !projected.ApplicationVersion.Equal(appVersion) || !projected.EnvironmentVersion.Equal(envVersion) {
			t.Fatalf("Vault projection lost registration versions: %+v, %v", projected, err)
		}
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.operation_receipts WHERE native_source_version IS NOT NULL
			AND proof_issuer IS NULL AND proof_type IS NULL AND proof_jti IS NULL AND proof_digest IS NULL`)
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.registration_proofs`)
		assertReservationCount(t, admin, 2, `SELECT count(*) FROM iori.audit_events a JOIN iori.operation_receipts r USING (operation_id)
			WHERE r.native_source_version IS NOT NULL`)
		_, err = runtime.Exec(ctx, `INSERT INTO iori.operation_receipts (native_source_version) VALUES ($1)`, appVersion)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(ctx, `UPDATE iori.operation_receipts SET native_source_version = $1`, envVersion)
		assertReservationSQLState(t, err, "42501")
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
