// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func verifyDatabaseBindingControlHTTPS(t *testing.T, authority *databaseEnrollmentAuthority, fact kindidentity.DatabaseEnrollmentConfirmation,
	platform, writer ownerhttp.Config, withdrawn *atomic.Bool,
) {
	t.Helper()
	receipt := enrollmentSubmissionRequest(t, fact, authority.openBaoSPKI, true).Receipt
	key := dborderowner.Key{Scope: fact.Scope, RequestID: "primary"}
	address := key.Scope.Address
	sourceID := databaseidentity.SourceID(key.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID,
		address.EnvironmentID, key.RequestID)
	target := kindidentity.DatabaseCurrentBindingTarget{
		Order: dborderowner.EffectOrder{Key: key, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
		Vault: vaultkv.Endpoint{Origin: "https://openbao.prt-openbao.svc.cluster.local:8200", Namespace: receipt.Namespace,
			KVMount: receipt.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		Binding: dborderowner.Binding{SourceID: sourceID, LogicalVersion: "initial",
			Reference: workloaddelivery.Reference{Path: receipt.BindingMount + "/data/orders/" + sourceID, Version: "1"}},
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID,
			MountAccessor: receipt.BindingAccessor},
		ServerSPKI: authority.openBaoSPKI,
	}
	now := time.Now().UTC()
	intent := kindidentity.DatabaseBindingControlRequest{Version: 1, Kind: kindidentity.DatabaseBindingAuthorize,
		Key: key, Generation: receipt.Generation, Nonce: uuid.NewString(), WriterSessionID: uuid.NewString(), StartedAt: now, Deadline: now.Add(2 * time.Second)}
	intent.Authorize = &kindidentity.DatabaseBindingGrantRequest{ID: intent.Nonce, ObservationID: uuid.NewString(),
		ActorUID: uuid.NewString(), Receipt: receipt, Target: target, Purpose: kindidentity.DatabaseCurrentBindingValues,
		Probe: dbordereffect.OpenBaoVersionOne}
	if !intent.Valid(time.Now()) {
		t.Fatal("invalid binding intent fixture")
	}
	var mu sync.Mutex
	var record *store.DatabaseBindingControl
	var submissions int
	authority.bindingControl = databaseBindingControlStorage{
		submit: func(_ context.Context, item store.DatabaseBindingControl) error {
			mu.Lock()
			defer mu.Unlock()
			if record != nil || item.Address != address || item.AssignmentGeneration != fact.AssignmentGeneration ||
				item.Revision != fact.AssignmentRevision || item.WALGeneration != fact.WALGeneration {
				return store.ErrDatabaseBindingControlConflict
			}
			submissions++
			record = &item
			return nil
		},
		read: func(_ context.Context, installation, nonce string) (*store.DatabaseBindingControl, error) {
			mu.Lock()
			defer mu.Unlock()
			if record == nil || record.InstallationID != installation || record.Nonce != nonce {
				return nil, nil
			}
			item := *record
			return &item, nil
		},
		claim: func(_ context.Context, installation, holder string) (*store.DatabaseBindingControl, error) {
			mu.Lock()
			defer mu.Unlock()
			if record == nil || installation != record.InstallationID || (record.Holder != "" && record.Holder != holder) ||
				len(record.Result) != 0 {
				return nil, nil
			}
			if record.Holder == "" {
				record.Holder, record.ClaimedAt = holder, time.Now().UTC()
			}
			item := *record
			return &item, nil
		},
		complete: func(_ context.Context, item store.DatabaseBindingControl) error {
			mu.Lock()
			defer mu.Unlock()
			if record == nil || record.Holder != item.Holder || !bytes.Equal(record.Request, item.Request) ||
				(len(record.Result) != 0 && !bytes.Equal(record.Result, item.Result)) {
				return store.ErrDatabaseBindingControlConflict
			}
			// PostgreSQL truncates the stored deadline to microseconds.
			item.ResultUntil = item.ResultUntil.Truncate(time.Microsecond)
			record = &item
			return nil
		},
	}
	client := func(transport ownerhttp.Config, path string) *ownerhttp.Client {
		t.Helper()
		transport.Path, transport.Timeout = path, time.Second
		transport.RequestLimit, transport.ResponseLimit = 2*kindidentity.DatabaseBindingControlLimit, kindidentity.DatabaseBindingControlLimit
		peer, err := ownerhttp.New(transport)
		if err != nil {
			t.Fatal(err)
		}
		return peer
	}
	packet, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	writerPeer := client(writer, kindidentity.DatabaseBindingControlRequestPath)
	post := func(peer *ownerhttp.Client, raw []byte, want int) {
		t.Helper()
		if _, status, _ := peer.PostStatus(t.Context(), raw); status != want {
			t.Fatalf("binding control status = %d, want %d", status, want)
		}
	}
	post(writerPeer, []byte(`{"dsn":"synthetic"}`), http.StatusBadRequest)
	tooLarge := append(bytes.Clone(packet), bytes.Repeat([]byte(" "), kindidentity.DatabaseBindingControlLimit)...)
	post(writerPeer, tooLarge, http.StatusBadRequest)
	post(writerPeer, append(bytes.Clone(packet), ' '), http.StatusBadRequest)
	post(writerPeer, packet, http.StatusOK)
	post(writerPeer, packet, http.StatusOK)
	mu.Lock()
	storedOnce := submissions == 1 && record != nil && bytes.Equal(record.Request, packet)
	mu.Unlock()
	if !storedOnce {
		t.Fatal("request was not recorded once with its original bytes")
	}
	changed := *intent.Authorize
	changed.Target.Order.AttemptID = uuid.NewString()
	conflict := intent
	conflict.Authorize = &changed
	encoded, err := json.Marshal(conflict)
	if err != nil {
		t.Fatal(err)
	}
	post(writerPeer, encoded, http.StatusConflict)

	worker, err := kindidentity.NewDatabaseBindingControlWorker(fact.Scope.InstallationID, platform)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		claim, err := worker.Claim(t.Context())
		if err != nil || claim == nil || claim.SHA256() != intent.SHA256() {
			t.Fatalf("lost response did not recover the exact claim: %v", err)
		}
	}
	other, err := kindidentity.NewDatabaseBindingControlWorker(fact.Scope.InstallationID, platform)
	if err != nil {
		t.Fatal(err)
	}
	if claim, err := other.Claim(t.Context()); err != nil || claim != nil {
		t.Fatalf("a replacement holder acquired live work: %v", err)
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	now = time.Now().UTC()
	grant := &kindidentity.DatabaseBindingGrant{Request: *intent.Authorize, WriterSessionID: intent.WriterSessionID, AssignmentSHA256: [32]byte{1},
		IssuedAt: now, ExpiresAt: intent.Deadline}
	grantBody, err := grant.ProofBody()
	if err != nil {
		t.Fatal(err)
	}
	grant.Proof = ed25519.Sign(private, grantBody)
	result := kindidentity.DatabaseBindingControlResult{RequestSHA256: intent.SHA256(), Grant: grant,
		MeasuredAt: now, ValidUntil: grant.ExpiresAt}
	message, err := result.ProofBody()
	if err != nil {
		t.Fatal(err)
	}
	result.Proof = ed25519.Sign(private, message)
	for range 2 {
		if err := worker.Complete(t.Context(), intent, result); err != nil {
			t.Fatalf("lost completion response did not recover the same proof: %v", err)
		}
	}
	read, err := kindidentity.NewDatabaseBindingControlSource(fact.Scope.InstallationID, writer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := read(t.Context(), intent)
	if err != nil || got == nil || !got.Verify(intent, public, time.Now()) {
		t.Fatalf("did not read the verified result: %v", err)
	}

	withdrawn.Store(true)
	defer withdrawn.Store(false)
	post(writerPeer, packet, http.StatusServiceUnavailable)
	mu.Lock()
	holder := record.Holder
	mu.Unlock()
	completion := kindidentity.DatabaseBindingControlCompletion{
		Claim: kindidentity.DatabaseBindingControlClaimRequest{Version: 1, Holder: holder, InstallationID: fact.Scope.InstallationID},
		Nonce: intent.Nonce, Result: result,
	}
	raw, err := json.Marshal(completion)
	if err != nil {
		t.Fatal(err)
	}
	post(client(platform, kindidentity.DatabaseBindingControlCompletePath), raw, http.StatusServiceUnavailable)
}
