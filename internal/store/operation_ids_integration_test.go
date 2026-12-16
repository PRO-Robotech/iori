// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const operationIDsMigrationVersion int64 = 20261205020000

func TestO08StoreOperationIDs(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_o08_runtime", "iori_o08_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_o08_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_o08_test`); err != nil {
			t.Errorf("remove O08 fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	migrateFixtureBefore(t, admin, operationIDsMigrationVersion)
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_o08_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_o08_runtime`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_o08_runtime`); err != nil {
			t.Errorf("remove O08 fixture runtime role: %v", err)
		}
	})
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	target := Address{"fixture-account", "legacy-project", "legacy-app", "legacy-environment"}
	actor := Creator{SubjectID: "user:o08-initiator", SubjectKind: "user", ClientID: "fixture-client"}
	vaultRequest := func(item int, label, operationID string) VaultIntentRequest {
		return VaultIntentRequest{
			Address: target, Kind: "secret", Action: "create", ItemID: fmt.Sprintf("ise-%017d", item), Name: label,
			OperationID: operationID, Nonce: "nonce-" + label, RequestID: "request-" + label, Key: "key-" + label,
			Actor: actor, Keys: []string{"password"}, Fingerprint: VaultFingerprint{RuleVersion: 1, KeyID: "fixture-hmac", MAC: sha256.Sum256([]byte(label))},
			Path: func(itemID string, version int64, operationID string) (string, error) {
				return fmt.Sprintf("test/%s/%d/%s", itemID, version, operationID), nil
			},
		}
	}
	closeRequest := func(intentID, operationID string) VaultCloseRequest {
		return VaultCloseRequest{
			Address: target, IntentID: intentID, OperationID: operationID, RequestID: "request-close", Key: "key-close-" + intentID,
			Actor: actor, Reason: "incident_stop", TicketID: "fixture-ticket",
			Fingerprint: VaultFingerprint{RuleVersion: 1, KeyID: "fixture-hmac", MAC: sha256.Sum256([]byte(intentID))},
		}
	}
	ordinaryRequest := func(label, operationID string) ReservationRequest {
		request := fixtureReservation("legacy-project", "legacy-app", "o08-env-"+label, "o08-key-"+label)
		request.OperationID = operationID
		return request
	}

	preexisting := vaultRequest(1, "preexisting", "preexisting-vault")
	preexisting.OwnerAccountID = target.AccountID
	preexistingClose := closeRequest(preexisting.OperationID, "preexisting-close")
	preexistingClose.OwnerAccountID = target.AccountID
	if err := repo.protected(ctx, target, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockVaultEnvironment(ctx, tx, target); err != nil {
			return false, err
		}
		intent, err := insertLegacyVaultCreate(ctx, tx, preexisting)
		if err != nil {
			return false, err
		}
		_, err = closeVaultIntent(ctx, tx, preexistingClose, intent)
		return true, err
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("migration_rejects_existing_ambiguity", func(t *testing.T) {
		request := ordinaryRequest("preexisting-duplicate", "preexisting-close")
		if _, err := repo.ReserveEnvironment(ctx, request); err != nil {
			t.Fatalf("create collision under the old schema: %v", err)
		}
		defer reservationFixtureExec(t, admin, `DELETE FROM iori.audit_events WHERE operation_id = 'preexisting-close';
			DELETE FROM iori.operation_receipts WHERE operation_id = 'preexisting-close'`)
		assertOperationIDConflict(t, Migrate(ctx, admin))
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM pg_catalog.pg_class
			WHERE oid = pg_catalog.to_regclass('iori.operation_ids')`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.schema_migrations WHERE version = 20261205020000`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.operation_receipts WHERE operation_id = 'preexisting-close'`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.vault_intents WHERE close_operation_id = 'preexisting-close'`)
	})

	t.Run("migration_waits_for_an_old_writer_before_backfill", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		// Start fresh migrator sessions with a default that would hide late commits.
		reservationFixtureExec(t, admin, `ALTER DATABASE iori_o08_test SET default_transaction_isolation = 'repeatable read'`)
		migrator := reservationFixturePool(t, socket, adminRole, database)
		var isolation string
		if err := migrator.QueryRow(ctx, `SHOW default_transaction_isolation`).Scan(&isolation); err != nil || isolation != "repeatable read" {
			t.Fatalf("want a repeatable read database default, got %q (%v)", isolation, err)
		}
		pid, release, first := holdVaultOperation(t, ctx, repo, vaultRequest(8, "old-writer", "old-writer"), insertLegacyVaultCreate)
		migrated := make(chan error, 1)
		go func() { migrated <- Migrate(ctx, migrator) }()
		waitForVaultBlocker(t, ctx, admin, adminRole, pid)
		release <- nil
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		if err := <-migrated; err != nil {
			t.Fatalf("backfill nonconflicting operation IDs: %v", err)
		}
	})

	t.Run("backfilled_ids_are_reserved", func(t *testing.T) {
		for _, operationID := range []string{"preexisting-vault", "preexisting-close", "old-writer"} {
			_, err := repo.ReserveEnvironment(ctx, ordinaryRequest(operationID, operationID))
			assertOperationIDConflict(t, err)
		}
	})

	t.Run("ordinary_first_rolls_back_vault_item", func(t *testing.T) {
		request := vaultRequest(2, "ordinary-first", "legacy-operation")
		_, err := repo.ReserveVaultIntent(ctx, request)
		assertOperationIDConflict(t, err)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.vault_items WHERE name = 'ordinary-first'`)
		scope, err := repo.LocateReceipt(ctx, request.OperationID)
		if err != nil || scope == nil || scope.RPC != ReplaceSpecRPC {
			t.Fatalf("ordinary receipt changed: %+v (%v)", scope, err)
		}
		request.OperationID = "retry-vault"
		if intent, err := repo.ReserveVaultIntent(ctx, request); err != nil || intent == nil || intent.ID != request.OperationID {
			t.Fatalf("retry lost the Vault idempotency slot: %+v (%v)", intent, err)
		}
	})

	t.Run("vault_first_rolls_back_environment_receipt_and_audit", func(t *testing.T) {
		request := vaultRequest(3, "vault-first", ids.NewID("ior"))
		intent, err := repo.ReserveVaultIntent(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CommitVaultIntent(ctx, *intent); err != nil {
			t.Fatal(err)
		}
		ordinary := ordinaryRequest("vault-first", request.OperationID)
		_, err = repo.ReserveEnvironment(ctx, ordinary)
		assertOperationIDConflict(t, err)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.environments WHERE environment_id = 'o08-env-vault-first'`)
		var receipts, auditEvents int
		if err := admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM iori.operation_receipts WHERE operation_id = $1),
			(SELECT count(*) FROM iori.audit_events WHERE operation_id = $1)`, request.OperationID).
			Scan(&receipts, &auditEvents); err != nil || receipts != 0 || auditEvents != 0 {
			t.Fatalf("losing reservation left %d receipts and %d audit events: %v", receipts, auditEvents, err)
		}
		scope, err := repo.LocateReceipt(ctx, intent.ID)
		if err != nil || scope == nil || scope.VaultItemID != intent.ItemID {
			t.Fatalf("Vault receipt changed: %+v (%v)", scope, err)
		}
		ordinary.OperationID = "retry-ordinary"
		if receipt, err := repo.ReserveEnvironment(ctx, ordinary); err != nil || receipt == nil || receipt.ID != ordinary.OperationID {
			t.Fatalf("retry lost the environment idempotency slot: %+v (%v)", receipt, err)
		}
	})

	t.Run("vault_close_shares_namespace_and_rolls_back_abandonment", func(t *testing.T) {
		request := vaultRequest(4, "close", "to-close")
		if _, err := repo.ReserveVaultIntent(ctx, request); err != nil {
			t.Fatal(err)
		}
		for _, operationID := range []string{"legacy-operation", "preexisting-vault", "preexisting-close"} {
			_, err := repo.CloseVaultIntent(ctx, closeRequest(request.OperationID, operationID))
			assertReservationSQLState(t, err, "23505")
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.vault_intents i JOIN iori.vault_items v USING (item_id)
			WHERE i.operation_id = 'to-close' AND i.state = 'PENDING' AND i.close_operation_id IS NULL
			AND i.audit_id IS NULL AND NOT v.abandoned`)
		close := closeRequest(request.OperationID, "new-close")
		for range 2 {
			if receipt, err := repo.CloseVaultIntent(ctx, close); err != nil || receipt == nil || receipt.ID != close.OperationID {
				t.Fatalf("close or exact replay lost its receipt: %+v (%v)", receipt, err)
			}
		}
		_, err := repo.ReserveEnvironment(ctx, ordinaryRequest("close", close.OperationID))
		assertOperationIDConflict(t, err)
		_, err = repo.ReserveVaultIntent(ctx, vaultRequest(5, "close-id", close.OperationID))
		assertOperationIDConflict(t, err)
	})

	t.Run("concurrent_writes_contend_on_the_same_operation_id", func(t *testing.T) {
		for i, label := range []string{"winner-commits", "winner-rolls-back"} {
			t.Run(label, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				notCommitted := errors.New("rollback first operation")
				pid, release, first := holdVaultOperation(t, ctx, repo, vaultRequest(6+i, label, label), reserveNewVaultIntent)
				second := make(chan error, 1)
				go func() {
					// Reserve a new application so the writers take disjoint
					// parent row locks and meet at the operation ID index.
					ordinary := ordinaryRequest(label, label)
					ordinary.Address.ApplicationID = "o08-app-" + label
					ordinary.ApplicationName = ordinary.Address.ApplicationID
					_, err := repo.ReserveApplication(ctx, ordinary)
					second <- err
				}()
				waitForVaultBlocker(t, ctx, admin, runtimeRole, pid)
				if i == 0 {
					release <- nil
					if err := <-first; err != nil {
						t.Fatal(err)
					}
					assertOperationIDConflict(t, <-second)
					assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.environments WHERE environment_id = 'o08-env-winner-commits'`)
					assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.applications WHERE application_id = 'o08-app-winner-commits'`)
				} else {
					release <- notCommitted
					if err := <-first; !errors.Is(err, notCommitted) {
						t.Fatalf("first writer did not roll back: %v", err)
					}
					if err := <-second; err != nil {
						t.Fatalf("second writer did not inherit the released ID: %v", err)
					}
					assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.vault_intents WHERE operation_id = 'winner-rolls-back'`)
				}
			})
		}
	})

	t.Run("skipped_insert_does_not_claim_an_id", func(t *testing.T) {
		reservationFixtureExec(t, admin, `SET LOCAL ROLE iori_owner;
			INSERT INTO iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id,
				idempotency_key, subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version,
				committed_at, result, revision, owner_account_id)
			SELECT account_id, project_id, application_id, environment_id, 'no-op-id', idempotency_key,
				subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at,
				result, revision, owner_account_id
			FROM iori.operation_receipts WHERE operation_id = 'legacy-operation'
			ON CONFLICT DO NOTHING;
			RESET ROLE`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.operation_ids WHERE operation_id = 'no-op-id'`)
		if _, err := repo.ReserveVaultIntent(ctx, vaultRequest(9, "after-no-op", "no-op-id")); err != nil {
			t.Fatalf("skipped INSERT reserved an ID: %v", err)
		}
	})

	t.Run("imported_closed_intent_claims_both_ids_for_its_lifetime", func(t *testing.T) {
		reservationFixtureExec(t, admin, `SET LOCAL ROLE iori_owner;
			INSERT INTO iori.vault_items (account_id, project_id, application_id, environment_id, kind, item_id,
				name, source_at, creator_id, creator_kind, creator_client_id, last_version, abandoned)
			SELECT account_id, project_id, application_id, environment_id, kind, 'ise-00000000000000010',
				'import', source_at, creator_id, creator_kind, creator_client_id, last_version, abandoned
			FROM iori.vault_items WHERE name = 'preexisting';
			INSERT INTO iori.vault_intents (account_id, project_id, application_id, environment_id, kind,
				item_id, action, operation_id, expected_version, version, nonce, path, owner_account_id,
				subject_id, subject_kind, client_id, idempotency_key, rule_version, hmac_key_id, request_mac,
				keys, created_at, state, committed_at, audit_id, request_id, close_operation_id,
				close_owner_account_id, close_subject_id, close_subject_kind, close_client_id, close_key,
				close_rule_version, close_hmac_key_id, close_mac, close_reason, close_ticket_id)
			SELECT account_id, project_id, application_id, environment_id, kind, 'ise-00000000000000010',
				action, 'imported-intent', expected_version, version, 'nonce-import', 'path-import',
				owner_account_id, subject_id, subject_kind, client_id, 'key-import', rule_version, hmac_key_id,
				request_mac, keys, created_at, state, committed_at, pg_catalog.gen_random_uuid(), request_id,
				'imported-close', close_owner_account_id, close_subject_id, close_subject_kind, close_client_id,
				'key-import-close', close_rule_version, close_hmac_key_id, close_mac, close_reason, close_ticket_id
			FROM iori.vault_intents WHERE operation_id = 'preexisting-vault';
			RESET ROLE`)
		_, err := admin.Exec(ctx, `UPDATE iori.vault_intents SET operation_id = 'renamed-intent' WHERE operation_id = 'imported-intent'`)
		assertReservationSQLState(t, err, "23514")
		_, err = admin.Exec(ctx, `UPDATE iori.vault_intents SET close_operation_id = 'renamed-close' WHERE operation_id = 'imported-intent'`)
		assertReservationSQLState(t, err, "23514")
		reservationFixtureExec(t, admin, `DELETE FROM iori.vault_intents WHERE operation_id = 'imported-intent'`)
		for _, operationID := range []string{"imported-intent", "imported-close"} {
			_, err := repo.ReserveEnvironment(ctx, ordinaryRequest(operationID, operationID))
			assertOperationIDConflict(t, err)
		}
	})

	t.Run("registry_is_private_to_the_schema_owner", func(t *testing.T) {
		_, err := runtime.Exec(ctx, `SELECT operation_id FROM iori.operation_ids`)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(ctx, `INSERT INTO iori.operation_ids VALUES ('unassigned')`)
		assertReservationSQLState(t, err, "42501")
		_, err = admin.Exec(ctx, `SET LOCAL ROLE iori_resolver; SELECT operation_id FROM iori.operation_ids`)
		assertReservationSQLState(t, err, "42501")
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM pg_catalog.pg_class c
			CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) AS acl
			WHERE c.oid = 'iori.operation_ids'::pg_catalog.regclass AND acl.grantee = 0`)
	})
}

// insertLegacyVaultCreate writes the pending create under the pre-O08 schema, where
// the current Store's readback cannot join the later registration receipts table.
func insertLegacyVaultCreate(ctx context.Context, tx pgx.Tx, request VaultIntentRequest) (*VaultIntent, error) {
	const version = 1
	path, err := request.Path(request.ItemID, version, request.OperationID)
	if err != nil {
		return nil, err
	}
	at, err := databaseCommitTime(ctx, tx)
	if err != nil {
		return nil, err
	}
	const insertItem = `INSERT INTO iori.vault_items
		(account_id, project_id, application_id, environment_id, kind, item_id, name, source_at,
			creator_id, creator_kind, creator_client_id, last_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
	if _, err := tx.Exec(ctx, insertItem, append(request.Address.args(), request.Kind, request.ItemID, request.Name, at,
		request.Actor.SubjectID, request.Actor.SubjectKind, request.Actor.ClientID, int64(version))...); err != nil {
		return nil, fmt.Errorf("insert legacy Vault item: %w", err)
	}
	const insertIntent = `INSERT INTO iori.vault_intents
		(account_id, project_id, application_id, environment_id, kind, item_id, action, operation_id,
			expected_version, version, nonce, path, owner_account_id, subject_id, subject_kind, client_id,
			idempotency_key, rule_version, hmac_key_id, request_mac, keys, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'create', $7, 0, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`
	if _, err := tx.Exec(ctx, insertIntent, append(request.Address.args(), request.Kind, request.ItemID, request.OperationID,
		int64(version), request.Nonce, path, request.OwnerAccountID, request.Actor.SubjectID, request.Actor.SubjectKind,
		request.Actor.ClientID, request.Key, request.Fingerprint.RuleVersion, request.Fingerprint.KeyID, request.Fingerprint.MAC[:], request.Keys, at)...); err != nil {
		return nil, fmt.Errorf("insert legacy Vault intent: %w", err)
	}
	return &VaultIntent{Address: request.Address, Kind: request.Kind, ItemID: request.ItemID, Action: "create", ID: request.OperationID}, nil
}

func holdVaultOperation(t *testing.T, ctx context.Context, repo *Store, request VaultIntentRequest,
	reserve func(context.Context, pgx.Tx, VaultIntentRequest) (*VaultIntent, error)) (int32, chan<- error, <-chan error) {
	t.Helper()
	request.OwnerAccountID = request.Address.AccountID
	held := make(chan int32, 1)
	release := make(chan error, 1)
	result := make(chan error, 1)
	go func() {
		result <- repo.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			if err := lockVaultEnvironment(ctx, tx, request.Address); err != nil {
				return false, err
			}
			if _, err := reserve(ctx, tx, request); err != nil {
				return false, err
			}
			var pid int32
			if err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid()`).Scan(&pid); err != nil {
				return false, err
			}
			held <- pid
			select {
			case err := <-release:
				return true, err
			case <-ctx.Done():
				return false, ctx.Err()
			}
		})
	}()
	select {
	case pid := <-held:
		return pid, release, result
	case err := <-result:
		t.Fatalf("first writer never inserted its operation: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return 0, nil, nil
}

func migrateFixtureBefore(t *testing.T, admin *pgxpool.Pool, excludedVersion int64) {
	t.Helper()
	ctx := t.Context()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, m := range migrations[1:] {
		if m.version >= excludedVersion {
			break
		}
		if err := m.run(ctx, tx, false); err != nil {
			t.Fatal(err)
		}
		checksum := sha256.Sum256([]byte(m.sql))
		if _, err := tx.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1, $2)`, m.version, checksum[:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func assertOperationIDConflict(t *testing.T, err error) {
	t.Helper()
	var dbErr *pgconn.PgError
	if !errors.As(err, &dbErr) || dbErr.Code != "23505" || dbErr.ConstraintName != "operation_ids_pkey" {
		t.Fatalf("want an operation ID uniqueness violation, got %v", err)
	}
}
