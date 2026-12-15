// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type vaultFixtureWAL struct {
	reject atomic.Bool
}

func (*vaultFixtureWAL) Open(ctx context.Context, primary Primary) (WALApproval, error) {
	return reservationFixtureWAL{}.Open(ctx, primary)
}

func (w *vaultFixtureWAL) Confirm(context.Context, WALApproval, WALBoundary) error {
	if w.reject.Load() {
		return errors.New("fixture standby did not confirm")
	}
	return nil
}

func TestW3StoreVaultIntent(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_vault_runtime", "iori_vault_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_vault_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_vault_test`); err != nil {
			t.Errorf("remove Vault fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	target := Address{"fixture-account", "legacy-project", "legacy-app", "legacy-environment"}
	seedDL01ReservationFixture(t, admin)
	// The environment and its first Vault item must have distinct source versions.
	reservationFixtureExec(t, admin, `UPDATE iori.applications SET created_at = created_at - interval '1 hour'
		WHERE application_id = 'legacy-app'`)
	var legacyCreatedAt time.Time
	if err := admin.QueryRow(ctx, `UPDATE iori.environments SET created_at = created_at - interval '1 hour'
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		RETURNING created_at`, target.args()...).Scan(&legacyCreatedAt); err != nil {
		t.Fatalf("set legacy Environment source time: %v", err)
	}
	migrateFixtureBefore(t, admin, vaultPublishedInventoryVersion)
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_vault_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_vault_runtime`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_vault_runtime`); err != nil {
			t.Errorf("remove Vault fixture role: %v", err)
		}
	})
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	wal := new(vaultFixtureWAL)
	repo, err := New(runtime, wal)
	if err != nil {
		t.Fatal(err)
	}
	actor := Creator{SubjectID: "user:initiator", SubjectKind: "user", ClientID: "client-a"}
	fingerprint := func(text string) VaultFingerprint {
		mac := hmac.New(sha256.New, []byte("test-only-hmac-key"))
		_, _ = mac.Write([]byte(text))
		return VaultFingerprint{RuleVersion: 1, KeyID: "fixture-hmac", MAC: [32]byte(mac.Sum(nil))}
	}
	request := func(action, operation string, version int64) VaultIntentRequest {
		return VaultIntentRequest{
			Address: target, Kind: "secret", Action: action, ItemID: "ise-00000000000000001",
			OperationID: operation, Nonce: "nonce-" + operation, RequestID: "request-" + operation,
			ExpectedVersion: version, Actor: actor, Key: "key-" + operation,
			Keys: []string{"password"}, Fingerprint: fingerprint(operation),
			Path: func(itemID string, version int64, operationID string) (string, error) {
				return fmt.Sprintf("test/%s/%d/%s", itemID, version, operationID), nil
			},
		}
	}
	reserve := func(input VaultIntentRequest) *VaultIntent {
		t.Helper()
		intent, err := repo.ReserveVaultIntent(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		return intent
	}
	commit := func(intent *VaultIntent) *VaultIntent {
		t.Helper()
		result, err := repo.CommitVaultIntent(ctx, *intent)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	create := request("create", "vault-op-create", 0)
	create.Name = "db-password"
	wal.reject.Store(true)
	if intent, err := repo.ReserveVaultIntent(ctx, create); intent != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed reservation became usable: %v", err)
	}
	wal.reject.Store(false)
	retry := create
	retry.OperationID, retry.ItemID, retry.Nonce = "retry-op", "ise-00000000000000002", "retry-nonce"
	pending := reserve(retry)
	if pending.ID != create.OperationID || pending.ItemID != create.ItemID || pending.Nonce != create.Nonce || pending.State != "PENDING" {
		t.Fatal("retry lost reservation identity")
	}
	environmentSource := legacyCreatedAt.UTC().Format(time.RFC3339)
	if environmentSource == pending.SourceVersion {
		t.Fatal("fixture does not distinguish the Environment and Vault item source versions")
	}
	assertPendingVaultGrant(t, repo, pending, environmentSource, create.Fingerprint)
	assertVaultPendingProjectionSnapshot(t, repo, target, actor, pending)
	for _, other := range []Creator{
		{SubjectID: actor.SubjectID, SubjectKind: actor.SubjectKind, ClientID: "other-client"},
		{SubjectID: "user:other", SubjectKind: actor.SubjectKind, ClientID: actor.ClientID},
		{SubjectID: actor.SubjectID, SubjectKind: "service_account", ClientID: actor.ClientID},
	} {
		assertVaultPendingProjectionSnapshot(t, repo, target, other)
	}
	otherTenant := target
	otherTenant.AccountID = "other-account"
	assertVaultPendingProjectionSnapshot(t, repo, otherTenant, actor)
	for _, lookup := range []struct {
		address                   Address
		kind, itemID, operationID string
	}{
		{otherTenant, pending.Kind, pending.ItemID, pending.ID},
		{target, "config", pending.ItemID, pending.ID},
		{target, pending.Kind, retry.ItemID, pending.ID},
		{target, pending.Kind, pending.ItemID, retry.OperationID},
	} {
		grant, err := repo.ReadVaultGrantIntent(ctx, lookup.address, lookup.kind, lookup.itemID, lookup.operationID)
		if grant != (VaultGrantIntent{}) || !errors.Is(err, ErrNotFound) {
			t.Fatalf("nonmatching Vault grant scope returned an intent: %v", err)
		}
	}
	wal.reject.Store(true)
	for _, address := range []Address{target, otherTenant} {
		if snapshot, err := repo.ReadVaultPendingProjectionIntents(ctx, address, actor); snapshot != nil || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed pending projection snapshot escaped the WAL boundary: %v", err)
		}
	}
	if grant, err := repo.ReadVaultGrantIntent(ctx, target, pending.Kind, pending.ItemID, pending.ID); grant != (VaultGrantIntent{}) || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed Vault grant read returned an intent: %v", err)
	}
	if grant, err := repo.ReadVaultGrantIntent(ctx, target, pending.Kind, pending.ItemID, retry.OperationID); grant != (VaultGrantIntent{}) || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed Vault grant read established intent absence: %v", err)
	}
	wal.reject.Store(false)
	if item, err := repo.ReadVaultItem(ctx, target, "secret", create.ItemID, 0); item != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("pending create was readable: %v", err)
	}
	competing := retry
	competing.Actor.ClientID = "client-b"
	if other, err := repo.ReserveVaultIntent(ctx, competing); other != nil || !errors.Is(err, ErrNameConflict) {
		t.Fatalf("other client's key unexpectedly shared a reservation: %v", err)
	}
	changed := retry
	changed.Fingerprint = fingerprint("changed-original-input")
	if other, err := repo.ReserveVaultIntent(ctx, changed); other != nil || !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("different input reused an intent: %v", err)
	}
	rotated := retry
	rotated.Fingerprint.KeyID = "new-key"
	rotated.Fingerprint.RuleVersion = 2
	rotated.MatchFingerprint = func(version int64, keyID string) ([32]byte, error) {
		if version != create.Fingerprint.RuleVersion || keyID != create.Fingerprint.KeyID {
			return [32]byte{}, errors.New("unexpected retained Vault rule or key")
		}
		return create.Fingerprint.MAC, nil
	}
	if replay := reserve(rotated); replay.ID != pending.ID || replay.ReservedNow {
		t.Fatal("key rotation changed the pending intent")
	}
	assertPendingVaultGrant(t, repo, pending, environmentSource, create.Fingerprint)
	otherActor := *pending
	otherActor.Actor.ClientID = "client-b"
	if other, err := repo.CommitVaultIntent(ctx, otherActor); other != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("another client could publish the reservation: %v", err)
	}
	// Exercise a publication second distinct from the durable registration source.
	reservationFixtureExec(t, admin, `SELECT pg_sleep(1)`)
	wal.reject.Store(true)
	if other, err := repo.CommitVaultIntent(ctx, *pending); other != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed commit returned a receipt: %v", err)
	}
	wal.reject.Store(false)

	created := commit(pending)
	// This version was committed by the schema without an inventory epoch.
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("upgrade an existing Vault inventory: %v", err)
	}
	assertPreviousVaultInventorySchemaPrefix(t, admin)
	environment, err := repo.GetEnvironment(ctx, target.EnvironmentID)
	if err != nil || environment.Address != target || !environment.CreatedAt.Equal(legacyCreatedAt) {
		t.Fatalf("read the same Environment after inventory migration: %v", err)
	}
	initialInventory := assertVaultPublishedProjectionPage(t, repo, target, nil, 1, 0,
		VaultPublishedProjectionVersion{Kind: created.Kind, ItemID: created.ItemID, Version: 1, Head: true})
	if initialInventory.Next != nil {
		t.Fatal("single existing version has a continuation")
	}
	_, err = runtime.Exec(ctx, `UPDATE iori.environments SET vault_inventory_epoch = 0`)
	assertReservationSQLState(t, err, "42501")
	commit(pending)
	assertVaultPublishedProjectionPage(t, repo, target, nil, 1, 0,
		VaultPublishedProjectionVersion{Kind: created.Kind, ItemID: created.ItemID, Version: 1, Head: true})
	assertVaultPendingProjectionSnapshot(t, repo, target, actor)
	grant, err := repo.ReadVaultGrantIntent(ctx, target, pending.Kind, pending.ItemID, pending.ID)
	if err != nil || grant != (VaultGrantIntent{State: VaultIntentCommitted}) {
		t.Fatalf("committed intent did not return its terminal state alone: %v", err)
	}
	if created.Item == nil || created.Item.Version != 1 || created.Item.SourceVersion != pending.SourceVersion {
		t.Fatal("create did not persist first version")
	}
	if created.Item.CreatedAt.Format(time.RFC3339) != pending.SourceVersion ||
		!created.CommittedAt.After(created.Item.CreatedAt) || !created.Item.UpdatedAt.Equal(created.CommittedAt) {
		t.Fatal("create receipt did not preserve the reservation time and the distinct publication time")
	}

	updateRequest := request("update", "vault-op-update", 1)
	update := reserve(updateRequest)
	assertPendingVaultGrant(t, repo, update, created.Item.SourceVersion, updateRequest.Fingerprint)
	assertVaultPendingProjectionSnapshot(t, repo, target, actor, update)
	abort := errors.New("roll back unpublished fixture version")
	err = repo.protected(ctx, target, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const insert = `INSERT INTO iori.vault_versions (account_id, project_id, application_id, environment_id,
			kind, item_id, version, operation_id, path, keys, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())`
		if _, err := tx.Exec(ctx, insert, append(target.args(), update.Kind, update.ItemID, update.Version, update.ID, update.Path, update.Keys)...); err != nil {
			return false, err
		}
		item, err := readVaultVersion(ctx, tx, target, update.Kind, update.ItemID, update.Version, false)
		if item != nil || !errors.Is(err, ErrNotFound) {
			return false, fmt.Errorf("unpublished version became readable: %v", err)
		}
		return false, abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	contender := request("update", "vault-op-contender", 1)
	if got, err := repo.ReserveVaultIntent(ctx, contender); got != nil || !errors.Is(err, ErrVaultIntentPending) {
		t.Fatalf("second update reserved the same object: %v", err)
	}
	closeRequest := VaultCloseRequest{
		Address: target, IntentID: update.ID, OperationID: "vault-op-close", RequestID: "request-close",
		Actor: Creator{SubjectID: "user:operator", SubjectKind: "user", ClientID: "admin-client"},
		Key:   "close-key", Reason: "incident_stop", TicketID: "incident-123", Fingerprint: fingerprint("close"),
	}
	var closeAuditID string
	if !t.Run("close_wins_over_concurrent_commit", func(t *testing.T) {
		ctx := t.Context()
		resumeGrantRead := pauseVaultGrantRead(t, repo, func(ctx context.Context, reader *Store) (VaultGrantIntent, error) {
			return reader.ReadVaultGrantIntent(ctx, update.Address, update.Kind, update.ItemID, update.ID)
		})
		var closed *VaultCloseReceipt
		var published *VaultIntent
		var closeErr, commitErr error
		raceVaultIntent(t, admin, runtimeRole, update,
			func(ctx context.Context) { closed, closeErr = repo.CloseVaultIntent(ctx, closeRequest) },
			func(ctx context.Context) { published, commitErr = repo.CommitVaultIntent(ctx, *update) },
		)
		if closeErr != nil || closed == nil || closed.Intent.State != VaultIntentClosed || closed.AuditID == "" {
			t.Fatalf("close active update: %v", closeErr)
		}
		closeAuditID = closed.AuditID
		if published != nil || !errors.Is(commitErr, ErrVaultIntentTerminal) {
			t.Fatalf("late publication accepted: %v", commitErr)
		}
		var persisted bool
		if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM iori.vault_versions WHERE operation_id = $1)`,
			update.ID).Scan(&persisted); err != nil || persisted {
			t.Fatalf("late publication wrote a version: persisted=%t, err=%v", persisted, err)
		}
		if item, err := repo.ReadVaultItem(ctx, target, update.Kind, update.ItemID, update.Version); item != nil || !errors.Is(err, ErrNotFound) {
			t.Fatalf("closed version became readable: %v", err)
		}
		if receipt, err := repo.ReadVaultReceipt(ctx, target, update.ID); receipt != nil || err != nil {
			t.Fatalf("closed intent acquired a publication receipt: %v", err)
		}
		if grant, err := resumeGrantRead(); err != nil || grant != (VaultGrantIntent{State: VaultIntentClosed}) {
			t.Fatalf("grant read kept a PENDING snapshot across the committed close: %v", err)
		}
		assertVaultPendingProjectionSnapshot(t, repo, target, actor)
		assertVaultPublishedProjectionPage(t, repo, target, nil, 1, 0,
			VaultPublishedProjectionVersion{Kind: created.Kind, ItemID: created.ItemID, Version: 1, Head: true})
		repeatedClose := closeRequest
		repeatedClose.OperationID, repeatedClose.RequestID = "another-close", "another-close-request"
		replayClose, err := repo.CloseVaultIntent(ctx, repeatedClose)
		if err != nil || !reflect.DeepEqual(replayClose, closed) {
			t.Fatalf("close did not replay its original receipt: %v", err)
		}
		for _, changedClose := range []struct {
			intentID, ticketID string
		}{
			{created.ID, closeRequest.TicketID},
			{closeRequest.IntentID, "incident-456"},
		} {
			conflict := repeatedClose
			conflict.IntentID, conflict.TicketID = changedClose.intentID, changedClose.ticketID
			if receipt, err := repo.CloseVaultIntent(ctx, conflict); receipt != nil || !errors.Is(err, ErrIdempotencyConflict) {
				t.Fatalf("changed intent or ticket reused a close receipt: %v", err)
			}
		}
		if got, err := repo.ReserveVaultIntent(ctx, request("update", "vault-op-update", 1)); got != nil || !errors.Is(err, ErrVaultIntentTerminal) {
			t.Fatalf("closed original key was released: %v", err)
		}
	}) {
		return
	}

	next := reserve(contender)
	if next.Version != update.Version+1 {
		t.Fatal("closed version was reused")
	}
	var publicationAuditID string
	if !t.Run("commit_wins_over_concurrent_close", func(t *testing.T) {
		ctx := t.Context()
		losingClose := closeRequest
		losingClose.IntentID, losingClose.OperationID = next.ID, "vault-op-close-after-commit"
		losingClose.Key, losingClose.RequestID = "close-after-commit", "request-close-after-commit"
		var published *VaultIntent
		var closed *VaultCloseReceipt
		var commitErr, closeErr error
		raceVaultIntent(t, admin, runtimeRole, next,
			func(ctx context.Context) { published, commitErr = repo.CommitVaultIntent(ctx, *next) },
			func(ctx context.Context) { closed, closeErr = repo.CloseVaultIntent(ctx, losingClose) },
		)
		if commitErr != nil || published == nil || published.State != VaultIntentCommitted || published.AuditID == "" ||
			published.Item == nil || published.Item.Version != 3 {
			t.Fatalf("commit did not publish the successor version: %v", commitErr)
		}
		publicationAuditID = published.AuditID
		if closed != nil || !errors.Is(closeErr, ErrVaultIntentTerminal) {
			t.Fatalf("close changed a committed intent: %v", closeErr)
		}
		if receipt, err := repo.ReadVaultReceipt(ctx, target, next.ID); err != nil || !reflect.DeepEqual(receipt, published) {
			t.Fatalf("losing close changed the original publication receipt: %v", err)
		}
		if head, err := repo.ReadVaultItem(ctx, target, next.Kind, next.ItemID, 0); err != nil || !reflect.DeepEqual(head, published.Item) {
			t.Fatalf("losing close changed the published head: %v", err)
		}
	}) {
		return
	}
	if old, err := repo.ReadVaultItem(ctx, target, "secret", create.ItemID, 1); err != nil || old.Path != created.Item.Path {
		t.Fatalf("previous published version no longer resolves: %v", err)
	}
	firstSecret := assertVaultPublishedProjectionPage(t, repo, target, nil, 1, 1,
		VaultPublishedProjectionVersion{Kind: created.Kind, ItemID: created.ItemID, Version: 1})
	if firstSecret.Next == nil {
		t.Fatal("live historical Secret page lost its continuation")
	}
	lastSecret := assertVaultPublishedProjectionPage(t, repo, target, firstSecret.Next, 1, 1,
		VaultPublishedProjectionVersion{Kind: next.Kind, ItemID: next.ItemID, Version: 3, Head: true})
	if lastSecret.Next != nil {
		t.Fatal("inventory included the closed gap or repeated the head")
	}
	receipt, err := repo.ReadVaultReceipt(ctx, target, created.ID)
	if err != nil || receipt == nil || receipt.Item == nil || receipt.Item.Version != 1 || receipt.AuditID == "" {
		t.Fatalf("receipt did not preserve original metadata: %v", err)
	}
	scope, err := repo.LocateReceipt(ctx, created.ID)
	if err != nil || scope == nil || scope.VaultKind != "secret" || scope.VaultItemID != created.ItemID ||
		scope.ClientID != actor.ClientID || scope.RPC != VaultRPC("secret", "create") {
		t.Fatalf("operation locator lost Vault authorization scope: %v", err)
	}
	readAudit := VaultReadAudit{Address: target, Actor: actor, Kind: "secret", ItemID: created.ItemID, Version: 1, RequestID: "value-read"}
	if err := repo.AuditVaultRead(ctx, readAudit); err != nil {
		t.Fatal(err)
	}
	events, err := repo.ListAuditEvents(ctx, target, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	rpcCounts := map[string]int{}
	for _, event := range events {
		rpcCounts[event.RPC]++
		switch event.RPC {
		case CloseVaultIntentRPC:
			if event.OperationID != closeRequest.OperationID || event.ID != closeAuditID {
				t.Fatalf("unexpected close audit: operation %s, event %s", event.OperationID, event.ID)
			}
		case VaultRPC("secret", "update"):
			if event.OperationID != next.ID || event.ID != publicationAuditID {
				t.Fatalf("unexpected publication audit: operation %s, event %s", event.OperationID, event.ID)
			}
		}
	}
	for _, rpc := range []string{ReplaceSpecRPC, VaultRPC("secret", "create"), VaultRPC("secret", "update"), CloseVaultIntentRPC, VaultRPC("secret", "read")} {
		if rpcCounts[rpc] != 1 {
			t.Fatalf("unexpected audit count for %s: %d", rpc, rpcCounts[rpc])
		}
	}

	anotherCreate := request("create", "vault-op-create-second-item", 0)
	anotherCreate.ItemID, anotherCreate.Name = "ise-00000000000000003", "backup-password"
	another := commit(reserve(anotherCreate))
	anotherUpdate := request("update", "vault-op-update-second-item", 1)
	anotherUpdate.ItemID, anotherUpdate.Key = another.ItemID, contender.Key
	anotherPending := reserve(anotherUpdate)
	if anotherPending.ID != anotherUpdate.OperationID || anotherPending.Version != 2 ||
		anotherPending.State != VaultIntentPending || !anotherPending.ReservedNow {
		t.Fatal("same key on another item failed to reserve its own update")
	}
	if original := reserve(contender); original.ID != contender.OperationID || original.ItemID != create.ItemID ||
		original.State != VaultIntentCommitted || original.ReservedNow {
		t.Fatal("another item's same key changed the original update receipt")
	}
	commit(anotherPending)
	anotherUpdate.OperationID = "retry-second-update"
	if original := reserve(anotherUpdate); original.ID != anotherPending.ID || original.ItemID != another.ItemID ||
		original.State != VaultIntentCommitted || original.ReservedNow {
		t.Fatal("same key on the second item did not replay its own receipt")
	}

	remove := request("delete", "vault-op-delete", 3)
	deletion := reserve(remove)
	assertPendingVaultGrant(t, repo, deletion, created.Item.SourceVersion, remove.Fingerprint)
	if got, err := repo.ReserveVaultIntent(ctx, request("update", "vault-op-blocked", 3)); got != nil || !errors.Is(err, ErrVaultIntentPending) {
		t.Fatalf("Delete did not occupy the common write slot: %v", err)
	}
	removed := commit(deletion)
	if removed.Item == nil || removed.Item.DeletedAt == nil || removed.Item.Version != 3 {
		t.Fatal("Delete did not publish its tombstone")
	}
	if old, err := repo.ReadVaultItem(ctx, target, "secret", create.ItemID, 1); old != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired historical version remained readable: %v", err)
	}
	if err := repo.AuditVaultRead(ctx, readAudit); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired values could still be audited for disclosure: %v", err)
	}
	exact := reserve(remove)
	if exact.AuditID != removed.AuditID || exact.Item == nil || exact.Item.DeletedAt == nil {
		t.Fatal("Delete replay lost its original receipt")
	}
	const configID = "icf-00000000000000001"
	configRequest := func(action string, expected int64) VaultIntentRequest {
		input := request(action, "vault-op-grant-config-"+action, expected)
		input.Kind, input.ItemID = "config", configID
		return input
	}
	createConfig := configRequest("create", 0)
	createConfig.Name = "grant-config"
	configPending := reserve(createConfig)
	if item, err := repo.ReadVaultGrantItem(ctx, target, "config", configID, 0); item != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("grant read accepted an unpublished Config: %v", err)
	}
	configV1 := commit(configPending).Item
	if configV1 == nil || configV1.Version != 1 {
		t.Fatal("fixture did not publish Config version 1")
	}
	resumeHeadRead := pauseVaultGrantRead(t, repo, func(ctx context.Context, reader *Store) (*VaultItem, error) {
		return reader.ReadVaultGrantItem(ctx, target, "config", configID, 0)
	})
	configV2 := commit(reserve(configRequest("update", 1))).Item
	if configV2 == nil || configV2.Version != 2 {
		t.Fatal("fixture did not advance the Config head")
	}
	if head, err := resumeHeadRead(); err != nil || head == nil || head.Version != 2 || head.Path != configV2.Path ||
		head.Address != target || head.ID != configID || head.SourceVersion != configV1.SourceVersion {
		t.Fatalf("grant read kept the former Config head after a committed update: %v", err)
	}
	if old, err := repo.ReadVaultGrantItem(ctx, target, "config", configID, 1); err != nil || old == nil || old.Version != 1 ||
		old.Path != configV1.Path || old.SourceVersion != configV1.SourceVersion {
		t.Fatalf("grant read could not select a live historical Config version: %v", err)
	}
	firstConfig := assertVaultPublishedProjectionPage(t, repo, target, nil, 1, 6,
		VaultPublishedProjectionVersion{Kind: "config", ItemID: configID, Version: 1})
	if firstConfig.Next == nil {
		t.Fatal("projection inventory lost its continuation at an exact page limit")
	}
	assertVaultPublishedProjectionPage(t, repo, target, firstConfig.Next, 1, 6,
		VaultPublishedProjectionVersion{Kind: "config", ItemID: configID, Version: 2, Head: true})
	if page := assertVaultPublishedProjectionPage(t, repo, target, nil, 0, 6); page.Next != nil {
		t.Fatal("an epoch-only inventory has a continuation")
	}
	if _, err := repo.ReadVaultPublishedProjectionPage(ctx, target, firstConfig.Next, 0); !errors.Is(err, ErrVaultPublishedProjectionCursor) {
		t.Fatalf("an epoch-only inventory accepted a continuation: %v", err)
	}
	if page, err := repo.ReadVaultPublishedProjectionPage(ctx, otherTenant, nil, 1); page.Versions != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("a different account returned an inventory: %+v, %v", page, err)
	}
	if page, err := repo.ReadVaultPublishedProjectionPage(ctx, otherTenant, nil, 0); page.Versions != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("an epoch-only read invented an Environment: %+v, %v", page, err)
	}
	wal.reject.Store(true)
	if item, err := repo.ReadVaultGrantItem(ctx, target, "config", configID, 0); item != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed grant read returned a published Config: %v", err)
	}
	if item, err := repo.ReadVaultGrantItem(ctx, target, "config", configID, 3); item != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed grant read established published Config absence: %v", err)
	}
	wal.reject.Store(false)
	resumeVersionRead := pauseVaultGrantRead(t, repo, func(ctx context.Context, reader *Store) (*VaultItem, error) {
		return reader.ReadVaultGrantItem(ctx, target, "config", configID, 1)
	})
	resumeInventory := pauseVaultGrantRead(t, repo, func(ctx context.Context, reader *Store) (VaultPublishedProjectionPage, error) {
		return reader.ReadVaultPublishedProjectionPage(ctx, target, firstConfig.Next, 1)
	})
	deletedConfig := commit(reserve(configRequest("delete", 2))).Item
	if deletedConfig == nil || deletedConfig.DeletedAt == nil {
		t.Fatal("fixture did not commit the Config tombstone")
	}
	if old, err := resumeVersionRead(); old != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("grant read accepted a historical Config version after its tombstone: %v", err)
	}
	if page, err := resumeInventory(); page.Versions != nil || !errors.Is(err, ErrVaultPublishedProjectionEpoch) {
		t.Fatalf("inventory continued through a concurrent retirement: %+v, %v", page, err)
	}
	assertVaultPublishedProjectionPage(t, repo, target, nil, 0, 7)
	assertVaultPublishedProjectionPage(t, repo, target, nil, 2, 7,
		VaultPublishedProjectionVersion{Kind: "secret", ItemID: another.ItemID, Version: 1},
		VaultPublishedProjectionVersion{Kind: "secret", ItemID: another.ItemID, Version: 2, Head: true})
	finalDelete := request("delete", "vault-op-final-delete", 2)
	finalDelete.ItemID = another.ItemID
	commit(reserve(finalDelete))
	empty := assertVaultPublishedProjectionPage(t, repo, target, nil, 1, 8)
	if empty.Next != nil {
		t.Fatal("empty inventory has a continuation")
	}
	wal.reject.Store(true)
	for _, after := range []*VaultPublishedProjectionCursor{nil, firstConfig.Next} {
		if page, err := repo.ReadVaultPublishedProjectionPage(ctx, target, after, 1); page.Versions != nil || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed projection inventory was usable: %+v, %v", page, err)
		}
	}
	if page, err := repo.ReadVaultPublishedProjectionPage(ctx, otherTenant, nil, 1); page.Versions != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed inventory established foreign scope absence: %+v, %v", page, err)
	}
	for _, address := range []Address{target, otherTenant} {
		if page, err := repo.ReadVaultPublishedProjectionPage(ctx, address, nil, 0); page.Versions != nil || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed epoch-only observation was usable: %+v, %v", page, err)
		}
	}
	wal.reject.Store(false)
	t.Run("confirmed project environments", func(t *testing.T) {
		assertVaultProjectionEnvironments(t, repo, admin, wal, target, legacyCreatedAt)
	})
	assertReservationSQLState(t, Rollback(ctx, admin), "0A000")
}

func assertVaultProjectionEnvironments(t *testing.T, repo *Store, admin *pgxpool.Pool, wal *vaultFixtureWAL,
	target Address, legacyCreatedAt time.Time,
) {
	t.Helper()
	ctx := t.Context()
	reservationFixtureExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed, created_at)
		VALUES ('fixture-account','legacy-project','dev-app','dev-app',true,'2026-12-07T08:09:10.321Z'),
			('fixture-account','legacy-project','pending-app','pending-app',false,now()),
			('fixture-account','other-project','foreign-project-app','foreign-project-app',true,now()),
			('other-account','legacy-project','foreign-account-app','foreign-account-app',true,now());
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed, created_at)
		VALUES ('fixture-account','legacy-project','dev-app','dev-environment','dev-environment',true,'2026-12-07T09:10:11.123Z'),
			('fixture-account','legacy-project','dev-app','pending-environment','pending-environment',false,now()),
			('fixture-account','legacy-project','pending-app','blocked-environment','blocked-environment',true,now()),
			('fixture-account','other-project','foreign-project-app','other-project-environment','other-project-environment',true,now()),
			('other-account','legacy-project','foreign-account-app','other-account-environment','other-account-environment',true,now());`)
	result, err := repo.ReadVaultProjectionEnvironments(ctx, target.AccountID, target.ProjectID)
	appVersion := time.Date(2026, 12, 7, 8, 9, 10, 0, time.UTC)
	envVersion := time.Date(2026, 12, 7, 9, 10, 11, 0, time.UTC)
	if err != nil || len(result) != 2 || result[0] != (VaultProjectionEnvironment{"dev-app", "dev-environment", appVersion, envVersion}) ||
		result[1].ApplicationID != target.ApplicationID || result[1].EnvironmentID != target.EnvironmentID ||
		!result[1].EnvironmentVersion.Equal(legacyCreatedAt.UTC().Truncate(time.Second)) {
		t.Fatalf("project inventory = %+v, %v", result, err)
	}
	if empty, err := repo.ReadVaultProjectionEnvironments(ctx, target.AccountID, "no-environment"); err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("confirmed empty inventory = %+v, %v", empty, err)
	}
	wal.reject.Store(true)
	for _, project := range []string{target.ProjectID, "no-environment"} {
		if inventory, err := repo.ReadVaultProjectionEnvironments(ctx, target.AccountID, project); inventory != nil || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed inventory = %+v, %v", inventory, err)
		}
	}
	wal.reject.Store(false)
	if _, err := admin.Exec(ctx, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		SELECT $1, $2, CASE WHEN i % 2 = 0 THEN $3 ELSE 'dev-app' END,
			'inventory-env-' || i, 'inventory-env-' || i, true FROM generate_series(1, $4::integer) AS i`,
		target.AccountID, target.ProjectID, target.ApplicationID, MaxVaultProjectionEnvironments); err != nil {
		t.Fatal(err)
	}
	if inventory, err := repo.ReadVaultProjectionEnvironments(ctx, target.AccountID, target.ProjectID); inventory != nil || !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("overflow inventory = %+v, %v", inventory, err)
	}
}

func assertVaultPublishedProjectionPage(t *testing.T, repo *Store, address Address, after *VaultPublishedProjectionCursor,
	limit int, epoch int64, expected ...VaultPublishedProjectionVersion,
) VaultPublishedProjectionPage {
	t.Helper()
	result, err := repo.ReadVaultPublishedProjectionPage(t.Context(), address, after, limit)
	if err != nil || result.Epoch != epoch || result.Versions == nil || !slices.Equal(result.Versions, expected) {
		t.Fatalf("published inventory = %+v, %v, want epoch %d and versions %+v", result, err, epoch, expected)
	}
	return result
}

func assertPreviousVaultInventorySchemaPrefix(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	var previous int64
	var expected int
	for _, m := range migrations {
		if m.version == vaultPublishedInventoryVersion {
			break
		}
		previous = m.version
		expected++
	}
	tx, err := admin.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	applied, err := appliedMigrations(ctx, tx, &previous)
	if err != nil || applied != expected {
		t.Fatalf("pre-epoch schema prefix ceased to satisfy the older binary: %d of %d, %v", applied, expected, err)
	}
}

func assertVaultPendingProjectionSnapshot(t *testing.T, repo *Store, address Address, actor Creator, pending ...*VaultIntent) {
	t.Helper()
	snapshot, err := repo.ReadVaultPendingProjectionIntents(t.Context(), address, actor)
	if err != nil || snapshot == nil || len(snapshot) != len(pending) {
		t.Fatalf("pending Vault projection snapshot size = %d, want %d: %v", len(snapshot), len(pending), err)
	}
	for i, want := range pending {
		if got := snapshot[i]; got != (VaultPendingProjectionIntent{
			Address: want.Address, Actor: want.Actor, Kind: want.Kind, ItemID: want.ItemID,
			IntentID: want.ID, Action: want.Action, Version: want.Version,
		}) {
			t.Fatalf("pending Vault projection snapshot returned different intent coordinates: %+v", got)
		}
	}
}

// raceVaultIntent holds the intent row while the first operation takes the Environment lock.
// PostgreSQL must observe the second operation queued behind the first before the row is released.
func raceVaultIntent(t *testing.T, admin *pgxpool.Pool, runtimeRole string, intent *VaultIntent, first, second func(context.Context)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	var holder int32
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid() FROM iori.vault_intents AS w WHERE `+vaultIntentScope+
		` AND w.operation_id = $5 AND w.state = 'PENDING' FOR NO KEY UPDATE`, append(intent.Address.args(), intent.ID)...).Scan(&holder); err != nil {
		t.Fatalf("hold pending Vault intent: %v", err)
	}
	workers.Go(func() { first(ctx) })
	winner := waitForVaultBlocker(t, ctx, admin, runtimeRole, holder)
	workers.Go(func() { second(ctx) })
	waitForVaultBlocker(t, ctx, admin, runtimeRole, winner)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("release pending Vault intent: %v", err)
	}
	workers.Wait()
}

func waitForVaultBlocker(t *testing.T, ctx context.Context, admin *pgxpool.Pool, runtimeRole string, blocker int32) int32 {
	t.Helper()
	const query = `SELECT pid FROM pg_catalog.pg_stat_activity
		WHERE datname = current_database() AND usename = $1 AND $2 = ANY(pg_catalog.pg_blocking_pids(pid))`
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting int32
		err := admin.QueryRow(ctx, query, runtimeRole, blocker).Scan(&waiting)
		if err == nil {
			return waiting
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("observe PostgreSQL sessions waiting on backend %d: %v", blocker, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no Vault transaction waited on PostgreSQL backend %d: %v", blocker, ctx.Err())
		case <-ticker.C:
		}
	}
}
