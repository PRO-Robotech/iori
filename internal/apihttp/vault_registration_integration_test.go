// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type nativeVaultRegistrationAuthority struct {
	*confirmationAuthority
	vault *w3VaultAuthority
}

func (a nativeVaultRegistrationAuthority) CheckRegistration(_ context.Context, input service.RegistrationQuery) (service.RegistrationSnapshot, error) {
	_, itemID, _ := strings.Cut(input.Object, ":")
	a.vault.mu.Lock()
	item, found := a.vault.registrations[itemID]
	a.vault.mu.Unlock()
	if !found || input.Address != item.Address || input.Object != "iori_"+item.Kind+":"+item.ItemID ||
		input.SourceVersion != item.SourceVersion || input.ExpectedNativeCreator != "user:dl01" ||
		input.ModelRevision != confirmationModel || input.ModelDigest != confirmationModelDigest ||
		!slices.Equal(input.Ancestors, []string{"iori_environment:" + item.Address.EnvironmentID,
			"iori_application:" + item.Address.ApplicationID, "project:" + item.Address.ProjectID, "account:" + item.Address.AccountID}) {
		return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
	}
	return service.RegistrationSnapshot{
		RegistrationQuery: input, Outcome: service.RegistrationConfirmed, ObservedAt: time.Now(), NativeCreatorMatched: true,
	}, nil
}

func testNativeVaultRegistration(t *testing.T, svc *service.Service, repo *store.Store, vault *w3VaultAuthority,
	owner *w3VaultOwner, wal *w3VaultWAL,
) {
	t.Helper()
	auth := nativeVaultRegistrationAuthority{confirmationAuthority: new(confirmationAuthority), vault: vault}
	svc, err := svc.WithReservations(repo, auth)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithConfirmation(service.ConfirmationConfig{
		NativeOnly: true, Registry: auth, CatalogRevision: confirmationCatalog,
		ModelRevision: confirmationModel, ModelDigest: confirmationModelDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	request := serveHTTP(t, svc, vault)
	const original = "user:dl01"
	version := time.Date(2026, 12, 4, 13, 12, 12, 123000, time.UTC)
	type target struct {
		kind, path, id, createID string
	}
	create := func(kind, name string) target {
		t.Helper()
		path := "/iori/v1/" + kind + "s"
		input := fmt.Sprintf(`{"environmentId":%q,"name":%q,"values":{"sample":"fixture"}}`, fixtureEnvironment, name)
		op := new(operation.Operation)
		request(ctx, http.MethodPost, path, input, name+"-create", fixtureToken).decode(t, op)
		receipt := new(ioriv1.VaultItemMutationReceipt)
		if op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetItem().GetRegistration() != "pending" ||
			receipt.GetItem().GetAddress().GetEnvironmentId() != fixtureEnvironment {
			t.Fatal("Create did not produce a pending receipt for the fixture Environment")
		}
		id := receipt.GetItem().GetId()
		return target{kind: kind, path: path + "/" + id + ":confirmRegistration", id: id, createID: op.GetId()}
	}
	config := create("config", "native-config-a")
	otherConfig := create("config", "native-config-b")
	secret := create("secret", "native-secret")
	beforeGrants, beforeDocuments := owner.effects()

	post := func(item target, createID string, stamp time.Time, key, token string) httpResult {
		return request(ctx, http.MethodPost, item.path, fmt.Sprintf(`{"createOperationId":%q,"kanameSourceVersion":%q}`,
			createID, stamp.Format(time.RFC3339Nano)), key, token)
	}
	call := func(item target, stamp time.Time) httpResult {
		return post(item, item.createID, stamp, item.createID, fixtureToken)
	}
	vault.register(config.kind, config.id, version)
	// A registered sibling cannot inherit another item's Create operation.
	post(config, otherConfig.createID, version, config.createID, fixtureToken).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	post(config, config.createID, version, config.createID, w3ForeignSubject).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	call(config, version.Add(time.Microsecond)).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
	vault.mu.Lock()
	fact := vault.registrations[config.id]
	fact.Address.EnvironmentID = secondEnvironment
	vault.registrations[config.id] = fact
	vault.mu.Unlock()
	call(config, version).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")

	confirm := func(item target, stamp time.Time, loseReply bool) *operation.Operation {
		t.Helper()
		vault.register(item.kind, item.id, stamp)
		if loseReply {
			wal.unconfirmedKey.Store(&item.createID)
			lost := call(item, stamp)
			wal.unconfirmedKey.Store(nil)
			lost.fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		}
		op := new(operation.Operation)
		call(item, stamp).decode(t, op)
		receipt := new(ioriv1.VaultItemRegistrationReceipt)
		if !op.GetDone() || !ids.IsValid(op.GetId(), "ior") || op.GetId() == item.createID ||
			op.GetPrincipalType()+":"+op.GetPrincipalId() != original || op.GetResponse().UnmarshalTo(receipt) != nil ||
			receipt.GetItemId() != item.id || receipt.GetKind() != item.kind || receipt.GetCreateOperationId() != item.createID ||
			receipt.GetAddress().GetEnvironmentId() != fixtureEnvironment || !receipt.GetKanameSourceVersion().AsTime().Equal(stamp) {
			t.Fatal("wrong terminal native Vault registration receipt")
		}
		found := new(operation.Operation)
		request(ctx, http.MethodGet, "/operations/"+op.GetId(), "", "", fixtureToken).decode(t, found)
		if !proto.Equal(op, found) {
			t.Fatal("Operation.Get returned a different confirmation")
		}
		path := strings.TrimSuffix(item.path, ":confirmRegistration")
		metadata := new(ioriv1.VaultItemMetadata)
		if item.kind == "config" {
			config := new(ioriv1.GetConfigResponse)
			request(ctx, http.MethodGet, path+"?includeValues=false", "", "", fixtureToken).decode(t, config)
			metadata = config.GetConfig()
		} else {
			request(ctx, http.MethodGet, path, "", "", fixtureToken).decode(t, metadata)
		}
		if metadata.GetId() != item.id || metadata.GetRegistration() != "registered" {
			t.Fatal("item metadata did not use the confirmed native source version")
		}
		itemSource, err := repo.ReadVaultGrantItem(ctx, w3VaultAddress, item.kind, item.id, 1)
		if err != nil || itemSource.SourceVersion != stamp.Format(time.RFC3339Nano) {
			t.Fatalf("grant read lost the immutable native source version: %v", err)
		}
		return op
	}
	first := confirm(config, version, true)
	confirm(otherConfig, version.Add(time.Microsecond), false)
	confirm(secret, version.Add(2*time.Microsecond), true)
	query := "/operations/" + first.GetId()
	request(ctx, http.MethodGet, query, "", "", w3ForeignSubject).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	vault.register(config.kind, config.id, version.Add(3*time.Microsecond))
	call(config, version.Add(3*time.Microsecond)).fail(t, http.StatusBadRequest, codes.InvalidArgument, "EVIDENCE_INVALID")
	request(ctx, http.MethodGet, query, "", "", fixtureToken).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	vault.register(config.kind, config.id, version)
	found := new(operation.Operation)
	request(ctx, http.MethodGet, query, "", "", fixtureToken).decode(t, found)
	if !proto.Equal(first, found) {
		t.Fatal("a later source version retargeted the receipt")
	}
	var receipts, operationIDs int
	err = wal.admin.QueryRow(ctx, `SELECT count(*), count(o.operation_id)
		FROM iori.vault_registration_receipts AS r LEFT JOIN iori.operation_ids AS o USING (operation_id)`).Scan(&receipts, &operationIDs)
	if err != nil || receipts != 3 || operationIDs != 3 {
		t.Fatalf("expected three unique durable confirmation operations, got %d receipts and %d IDs: %v", receipts, operationIDs, err)
	}
	if grants, documents := owner.effects(); grants != beforeGrants || documents != beforeDocuments {
		t.Fatal("metadata confirmation contacted Vault")
	}
}
