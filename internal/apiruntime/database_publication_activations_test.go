// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func verifyDatabasePublicationActivationHTTPS(t *testing.T, authority *databaseEnrollmentAuthority,
	fact kindidentity.DatabaseEnrollmentConfirmation, platform, writer ownerhttp.Config, revoked *atomic.Bool,
) {
	t.Helper()
	scope := fact.Scope
	var mu sync.Mutex
	var persisted store.DatabasePublicationActivation
	var completed, revokeAfterRead bool
	authority.activation = databasePublicationActivationStorage{
		record: func(_ context.Context, item store.DatabasePublicationActivation, finish bool) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if persisted.Payload == nil && !finish {
				persisted = item
			}
			if !bytes.Equal(persisted.Payload, item.Payload) || persisted.WriterSessionID != item.WriterSessionID {
				return false, store.ErrDatabasePublicationActivationConflict
			}
			if revokeAfterRead && completed {
				revoked.Store(true)
			}
			completed = completed || finish
			return completed, nil
		},
		pull: func(_ context.Context, asked dborderowner.Scope, writer string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if asked != scope || writer != persisted.WriterSessionID || completed {
				return nil, nil
			}
			return bytes.Clone(persisted.Payload), nil
		},
	}
	receipt := enrollmentDirectoryActivationReceipt(t, fact, authority.openBaoSPKI)
	rpc := platform
	rpc.Path, rpc.Timeout = kindidentity.BaoDatabasePublicationActivationPath, dborderowner.DatabaseProviderProbeLifetime
	rpc.RequestLimit, rpc.ResponseLimit = kindidentity.BaoDatabasePublicationActivationLimit, kindidentity.BaoDatabasePublicationActivationLimit
	call, err := ownerhttp.New(rpc)
	if err != nil {
		t.Fatal(err)
	}
	packet := kindidentity.BaoDatabasePublicationActivationRequest{Version: 1, Nonce: uuid.NewString(), Receipt: receipt}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wire := encode(packet)
	assertStatus := func(request []byte, want int) {
		t.Helper()
		if _, code, err := call.PostStatus(t.Context(), request); code != want || err != nil {
			t.Fatalf("activation returned %d, %v; want %d", code, err, want)
		}
	}
	stale := packet
	stale.Receipt.Assignment.AssignmentRevision--
	assertStatus(encode(stale), http.StatusServiceUnavailable)
	badPin := packet
	badPin.Receipt.Data.Pin.ServerSPKISHA256[0] ^= 1
	badPin.Receipt.Metadata.ServerSPKISHA256 = badPin.Receipt.Data.Pin.ServerSPKISHA256
	assertStatus(encode(badPin), http.StatusForbidden)
	checkResult := func(completed bool) {
		t.Helper()
		raw, err := call.Post(t.Context(), wire)
		var reply kindidentity.BaoDatabasePublicationActivationResponse
		if err != nil || json.Unmarshal(raw, &reply) != nil || reply != packet.Response(encode(receipt), completed) {
			t.Fatalf("activation completed=%t: %+v, %v", completed, reply, err)
		}
	}
	pull, finish, err := kindidentity.NewDatabasePublicationActivationWriter(scope.InstallationID, writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := finish(t.Context(), receipt); err == nil {
		t.Fatal("completed an intent before submission")
	}
	checkResult(false)
	if got, err := pull(t.Context(), scope, uuid.NewString()); err != nil || got != nil {
		t.Fatalf("another writer recovered pending work: %v", err)
	}
	revoked.Store(true)
	if got, err := pull(t.Context(), scope, receipt.Assignment.WriterSessionID); err == nil || got != nil {
		t.Fatal("current authorization was not checked on pull")
	}
	revoked.Store(false)
	got, err := pull(t.Context(), scope, receipt.Assignment.WriterSessionID)
	if err != nil || got == nil || !bytes.Equal(encode(*got), encode(receipt)) {
		t.Fatalf("the writer did not recover the original immutable receipt: %v", err)
	}
	foreign := *got
	foreign.Assignment.WriterSessionID = uuid.NewString()
	if err := finish(t.Context(), foreign); err == nil {
		t.Fatal("the writer completed a different receipt")
	}
	if err := finish(t.Context(), *got); err != nil {
		t.Fatal(err)
	}
	checkResult(true)
	activate, err := kindidentity.NewBaoDatabasePublicationActivationClient(scope, platform)
	if err != nil {
		t.Fatal(err)
	}
	if err := activate(t.Context(), receipt); err != nil {
		t.Fatalf("platform could not recover its completed response: %v", err)
	}
	mu.Lock()
	revokeAfterRead = true
	mu.Unlock()
	assertStatus(wire, http.StatusServiceUnavailable)
	revoked.Store(false)
}

func enrollmentDirectoryActivationReceipt(t *testing.T, fact kindidentity.DatabaseEnrollmentConfirmation,
	server [sha256.Size]byte,
) kindidentity.BaoDatabasePublicationReceipt {
	t.Helper()
	fact.WriterSessionID = uuid.NewString()
	scope, a := fact.Scope, fact.Scope.Address
	const request = "primary"
	source := databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, request)
	endpoint := vaultkv.Endpoint{Origin: "https://openbao.example", KVMount: databaseidentity.OpenBaoBindingMount,
		Namespace: databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID),
		AuthMode:  vaultkv.AuthProtectedOAuth}
	enrollment := databaseidentity.OpenBaoEnrollment{Generation: fact.EnrollmentGeneration, NamespaceID: "vault-namespace", MountAccessor: "kv_binding"}
	read := dborderowner.OpenBaoBindingRead{Scope: scope, Vault: endpoint,
		Path: endpoint.KVMount + "/subkeys/orders/" + source, Version: "1"}
	prefix := endpoint.KVMount + "/data/orders"
	metadata, err := kindidentity.BaoDatabaseMetadataPin(read, prefix, enrollment, server)
	if err != nil {
		t.Fatal(err)
	}
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(enrollment.Generation, source)
	if err != nil {
		t.Fatal(err)
	}
	return kindidentity.BaoDatabasePublicationReceipt{Key: dborderowner.Key{Scope: scope, RequestID: request},
		SourceDigest: "sha256:" + strings.Repeat("a", 64), Assignment: fact, Metadata: metadata,
		Data: dborderowner.OpenBaoDatabaseDataFenceRequest{Pin: dborderowner.OpenBaoDatabaseDataFencePin{
			Scope: scope, Vault: endpoint, Path: prefix + "/" + source, Role: role, ServerSPKISHA256: server,
			Enrollment: dborderowner.OpenBaoDatabaseDataIssuerEnrollment{SourceID: source, Enrollment: enrollment,
				AuthMountAccessor: "auth_cert_fixture", EntityID: uuid.NewString() + "." + enrollment.NamespaceID,
				AliasID: uuid.NewString() + "." + enrollment.NamespaceID, CertificateSHA256: sha256.Sum256([]byte("issued certificate")),
				TokenTTL: dborderowner.OpenBaoDatabaseDataMaxTokenTTL}}}}
}
