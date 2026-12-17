// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestVaultHumanProjectionRoster(t *testing.T) {
	repo, admin, wal := vaultProjectionProjectPagesFixture(t)
	ctx := t.Context()
	target := Address{AccountID: "self-account", ProjectID: "personal-project",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	reservationFixtureExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ('self-account','personal-project','iap-0123456789abcdefg','personal',true);
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ('self-account','personal-project','iap-0123456789abcdefg','ien-0123456789abcdefg','first',true)`)
	const primary = "user-client"
	request := func(n int, actor Creator) VaultIntentRequest {
		return VaultIntentRequest{
			Address: target, Kind: "config", Action: "create", ItemID: fmt.Sprintf("icf-%017d", n),
			Name: fmt.Sprintf("app-config-%03d", n), OperationID: fmt.Sprintf("operation-%03d", n),
			Nonce: fmt.Sprintf("nonce-%03d", n), RequestID: fmt.Sprintf("request-%03d", n),
			Actor: actor, Key: fmt.Sprintf("idempotency-%03d", n), Keys: []string{"private-key-name"},
			Fingerprint: VaultFingerprint{RuleVersion: 1, KeyID: "private-hmac-key-id"},
			Path:        func(itemID string, _ int64, _ string) (string, error) { return "private/path/" + itemID, nil },
		}
	}
	read := func(client string, after *VaultHumanProjectionScope) VaultHumanProjectionPage {
		t.Helper()
		page, err := repo.ReadVaultHumanProjectionPage(ctx, client, after)
		if err != nil || page.Scopes == nil {
			t.Fatalf("read roster: %+v, %v", page, err)
		}
		return page
	}
	reserve := func(q VaultIntentRequest) *VaultIntent {
		t.Helper()
		intent, err := repo.ReserveVaultIntent(ctx, q)
		if err != nil || intent == nil {
			t.Fatalf("reserve fixture Vault write: %v", err)
		}
		return intent
	}
	initiator := Creator{SubjectID: "user:fresh-human", SubjectKind: "user", ClientID: primary}
	firstScope := VaultHumanProjectionScope{Address: target, SubjectID: initiator.SubjectID}
	if empty := read(primary, nil); len(empty.Scopes) != 0 || empty.Next != nil {
		t.Fatalf("empty installation roster: %+v", empty)
	}
	listener, err := admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Release()
	if _, err := listener.Exec(ctx, "LISTEN "+VaultHumanProjectionWakeupChannel); err != nil {
		t.Fatal(err)
	}
	verifyHint := func(want bool) {
		t.Helper()
		deadline := 100 * time.Millisecond
		if want {
			deadline = time.Second
		}
		wait, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		notice, err := listener.Conn().WaitForNotification(wait)
		if want {
			if err != nil || notice == nil || notice.Channel != VaultHumanProjectionWakeupChannel || notice.Payload != "" {
				t.Fatalf("confirmed human transition did not send an empty reconciliation hint: %v", err)
			}
		} else if notice != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a replay or unconfirmed human transition sent a hint: %v", err)
		}
	}
	wal.reject.Store(true)
	first := request(1, initiator)
	if intent, err := repo.ReserveVaultIntent(ctx, first); intent != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed reservation: %+v, %v", intent, err)
	}
	if page, err := repo.ReadVaultHumanProjectionPage(ctx, primary, nil); page.Scopes != nil || page.Next != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed retention leaked: %+v, %v", page, err)
	}
	if exists, err := repo.ReadVaultHumanProjectionScope(ctx, primary, firstScope); exists || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed point read leaked: %t, %v", exists, err)
	}
	verifyHint(false)
	wal.reject.Store(false)
	intent := reserve(first)
	if intent.ReservedNow {
		t.Fatal("WAL confirmation failure replaced its durable reservation")
	}
	verifyHint(false)
	if page := read(primary, nil); len(page.Scopes) != 1 || page.Scopes[0] != firstScope {
		t.Fatalf("first confirmed reservation omitted: %+v", page)
	}
	committed, err := repo.CommitVaultIntent(ctx, *intent)
	if err != nil {
		t.Fatal(err)
	}
	verifyHint(true)
	if replay, err := repo.CommitVaultIntent(ctx, *intent); err != nil || replay.AuditID != committed.AuditID {
		t.Fatalf("commit replay lost its receipt: %v", err)
	}
	if current := reserve(first); current.State != VaultIntentCommitted || current.ID != committed.ID {
		t.Fatal("committed replay replaced its receipt")
	}
	verifyHint(false)
	// A Config update moves the read capability to the new version, and
	// deletion withdraws it. Neither transition can rely on a pending pass.
	next := request(6, initiator)
	next.Path = func(itemID string, version int64, op string) (string, error) {
		return fmt.Sprintf("private/path/%s/%d/%s", itemID, version, op), nil
	}
	for i, action := range []string{"create", "update", "delete"} {
		change := request(6+i, initiator)
		change.Action, change.ItemID, change.Path = action, next.ItemID, next.Path
		change.ExpectedVersion = int64(i)
		pending := reserve(change)
		verifyHint(true)
		receipt, err := repo.CommitVaultIntent(ctx, *pending)
		if err != nil || receipt.State != VaultIntentCommitted {
			t.Fatalf("publish %s: %v", action, err)
		}
		verifyHint(true)
		if again, err := repo.CommitVaultIntent(ctx, *pending); err != nil || again.AuditID != receipt.AuditID {
			t.Fatalf("replay %s: %v", action, err)
		}
		verifyHint(false)
	}
	unconfirmed := reserve(request(9, initiator))
	verifyHint(true)
	wal.reject.Store(true)
	if receipt, err := repo.CommitVaultIntent(ctx, *unconfirmed); receipt != nil || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed publication: %v", err)
	}
	verifyHint(false)
	wal.reject.Store(false)
	if receipt, err := repo.CommitVaultIntent(ctx, *unconfirmed); err != nil || receipt.State != VaultIntentCommitted {
		t.Fatalf("recover committed receipt: %v", err)
	}
	verifyHint(false)
	closer := Creator{SubjectID: "user:operator", SubjectKind: "user", ClientID: primary}
	second := request(2, initiator)
	closed := reserve(second)
	verifyHint(true)
	replay := reserve(second)
	if replay.ReservedNow || replay.ID != closed.ID || replay.Version != closed.Version {
		t.Fatal("pending replay replaced its reservation")
	}
	verifyHint(false)
	if _, err := repo.CloseVaultIntent(ctx, VaultCloseRequest{
		Address: target, IntentID: closed.ID, OperationID: "close-002", RequestID: "close-req-002", Actor: closer,
		Key: "close-idempotency-002", Reason: "incident_stop", TicketID: "incident-002",
		Fingerprint: VaultFingerprint{RuleVersion: 1, KeyID: "private-hmac-key-id"},
	}); err != nil {
		t.Fatal(err)
	}
	assertVaultPendingProjectionSnapshot(t, repo, target, initiator)
	if page := read(primary, nil); len(page.Scopes) != 1 || page.Scopes[0] != firstScope {
		t.Fatalf("terminal transitions erased, duplicated or assigned the scope to the closer: %+v", page)
	}
	service := request(3, Creator{SubjectID: "service_account:probe", SubjectKind: "service_account", ClientID: primary})
	wrongOwner := request(4, Creator{SubjectID: "user:foreign-owner", SubjectKind: "user", ClientID: primary})
	wrongOwner.OwnerAccountID = "other-account"
	for _, unrelated := range []VaultIntentRequest{service, wrongOwner} {
		pending := reserve(unrelated)
		verifyHint(false)
		if _, err := repo.CommitVaultIntent(ctx, *pending); err != nil {
			t.Fatalf("commit unrelated work: %v", err)
		}
		verifyHint(false)
	}
	reserve(request(5, Creator{SubjectID: "user:other-client-human", SubjectKind: "user", ClientID: "other-client"}))
	if page := read(primary, nil); len(page.Scopes) != 1 || page.Scopes[0] != firstScope {
		t.Fatalf("unrelated reservation enrolled into the pinned client roster: %+v", page)
	}
	if page := read("other-client", nil); len(page.Scopes) != 1 || page.Scopes[0].SubjectID != "user:other-client-human" {
		t.Fatalf("another client did not have a disjoint roster: %+v", page)
	}
	neighbor := firstScope
	neighbor.Address.ProjectID = "neighbor-project"
	for _, lookup := range []struct {
		Client string
		Scope  VaultHumanProjectionScope
		Want   bool
	}{
		{primary, firstScope, true},
		{"other-client", firstScope, false},
		{primary, neighbor, false},
		{primary, VaultHumanProjectionScope{Address: target, SubjectID: closer.SubjectID}, false},
	} {
		got, err := repo.ReadVaultHumanProjectionScope(ctx, lookup.Client, lookup.Scope)
		if err != nil || got != lookup.Want {
			t.Fatalf("exact roster membership for %+v = %t, %v", lookup, got, err)
		}
	}
	for i := range MaxVaultHumanProjectionPage {
		reserve(request(20+i, Creator{SubjectID: fmt.Sprintf("user:person-%03d", i), SubjectKind: "user", ClientID: primary}))
	}
	page := read(primary, nil)
	if len(page.Scopes) != MaxVaultHumanProjectionPage || page.Next == nil || page.Scopes[0] != firstScope ||
		*page.Next != page.Scopes[MaxVaultHumanProjectionPage-1] {
		t.Fatalf("invalid first page: %+v", page)
	}
	tail := read(primary, page.Next)
	if len(tail.Scopes) != 1 || tail.Next != nil || tail.Scopes[0].SubjectID != "user:person-031" {
		t.Fatalf("invalid continuation: %+v", tail)
	}

	source, err := time.Parse(time.RFC3339Nano, committed.Item.SourceVersion)
	if err != nil {
		t.Fatal(err)
	}
	firstRead := VaultHumanProjectionRead{
		Scope: VaultHumanProjectionScope{Address: target, SubjectID: "user:invited-reader"}, PrimaryClientID: primary,
		Kind: committed.Kind, ItemID: committed.ItemID, Version: committed.Version, RegistrationSource: source, RequireHead: true,
	}
	for _, change := range []func(*VaultHumanProjectionRead){
		func(read *VaultHumanProjectionRead) { read.Version++ },
		func(read *VaultHumanProjectionRead) { read.RegistrationSource = source.Add(time.Second) },
		func(read *VaultHumanProjectionRead) { read.Scope.Address.ProjectID = "foreign-project" },
		func(read *VaultHumanProjectionRead) { read.Scope.SubjectID = "service_account:probe" },
	} {
		bad := firstRead
		change(&bad)
		if err := repo.RecordVaultHumanProjectionRead(ctx, bad); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unavailable read target enrolled: %v", err)
		}
	}
	if found, err := repo.ReadVaultHumanProjectionScope(ctx, primary, firstRead.Scope); found || err != nil {
		t.Fatalf("unsuccessful read enrolled the invited human: %t, %v", found, err)
	}
	wal.reject.Store(true)
	if err := repo.RecordVaultHumanProjectionRead(ctx, firstRead); !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed enrollment returned success: %v", err)
	}
	if found, err := repo.ReadVaultHumanProjectionScope(ctx, primary, firstRead.Scope); found || !errors.Is(err, ErrWALUnavailable) {
		t.Fatalf("unconfirmed read enrollment became usable: %t, %v", found, err)
	}
	wal.reject.Store(false)
	if err := repo.RecordVaultHumanProjectionRead(ctx, firstRead); err != nil {
		t.Fatalf("retry retain read-only participant: %v", err)
	}
	if found, err := repo.ReadVaultHumanProjectionScope(ctx, primary, firstRead.Scope); !found || err != nil {
		t.Fatalf("ready-to-reconcile read scope was lost: %t, %v", found, err)
	}

	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE iori_runtime`); err != nil {
		t.Fatal(err)
	}
	var canRead, canWrite bool
	if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user, 'iori.vault_human_projection_scopes', 'SELECT'),
		has_table_privilege(current_user, 'iori.vault_human_projection_scopes', 'INSERT')`).Scan(&canRead, &canWrite); err != nil || canRead || canWrite {
		t.Fatalf("runtime role obtained direct roster table access: %t/%t, %v", canRead, canWrite, err)
	}
}
