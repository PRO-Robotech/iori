// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func verifyDatabasePublicationReadsHTTPS(t *testing.T, authority *databaseEnrollmentAuthority, fact kindidentity.DatabaseEnrollmentConfirmation,
	platform, writer ownerhttp.Config, revoked *atomic.Bool,
) {
	t.Helper()
	scope := fact.Scope
	var mu sync.Mutex
	var persisted store.DatabasePublicationRead
	authority.publicationReads = databasePublicationReadStorage{
		submit: func(_ context.Context, item store.DatabasePublicationRead) error {
			mu.Lock()
			defer mu.Unlock()
			if persisted.Nonce != "" && !bytes.Equal(persisted.Request, item.Request) {
				return store.ErrDatabasePublicationReadConflict
			}
			persisted = item
			return nil
		},
		read: func(_ context.Context, asked dborderowner.Scope, nonce string) (*store.DatabasePublicationRead, error) {
			mu.Lock()
			defer mu.Unlock()
			if asked != scope || nonce != persisted.Nonce || !time.Now().Before(persisted.Deadline) {
				return nil, nil
			}
			copy := persisted
			return &copy, nil
		},
		claim: func(_ context.Context, asked dborderowner.Scope, holder string) (*store.DatabasePublicationRead, error) {
			mu.Lock()
			defer mu.Unlock()
			if asked != scope || persisted.Nonce == "" || (persisted.Holder != "" && holder != persisted.Holder) || len(persisted.Result) != 0 {
				return nil, nil
			}
			persisted.Holder = holder
			if persisted.ClaimedAt.IsZero() {
				persisted.ClaimedAt = time.Now()
			}
			copy := persisted
			return &copy, nil
		},
		complete: func(_ context.Context, item store.DatabasePublicationRead) error {
			mu.Lock()
			defer mu.Unlock()
			if item.Holder != persisted.Holder || !bytes.Equal(persisted.Request, item.Request) {
				return store.ErrDatabasePublicationReadConflict
			}
			persisted = item
			return nil
		},
	}
	base := enrollmentDirectoryActivationReceipt(t, fact, authority.openBaoSPKI)
	readback := enrollmentSubmissionRequest(t, fact, authority.openBaoSPKI, true)
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(readback.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := kindidentity.DatabasePublicationReadRequest{Version: 1, Kind: "current", Key: base.Key, Nonce: uuid.NewString(),
		DecisionID: uuid.NewString(), Generation: fact.EnrollmentGeneration, ReceiptSHA256: digest,
		StartedAt: now, Deadline: now.Add(2 * time.Second)}
	encode := func(value any) []byte {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	wire := encode(request)
	config := platform
	config.Path, config.Timeout = kindidentity.DatabasePublicationCurrentPath, dborderowner.DatabaseProviderProbeLifetime
	config.RequestLimit, config.ResponseLimit = kindidentity.DatabasePublicationReadLimit, kindidentity.DatabasePublicationReadLimit
	rpc, err := ownerhttp.New(config)
	if err != nil {
		t.Fatal(err)
	}
	result := func(want bool) {
		t.Helper()
		raw, err := rpc.Post(t.Context(), wire)
		var response kindidentity.DatabasePublicationReadResponse
		if err != nil || json.Unmarshal(raw, &response) != nil || response.Request != request || (response.Result != nil) != want {
			t.Fatalf("unexpected publication response, want observation=%t: %v", want, err)
		}
	}
	result(false)
	modified := request
	modified.DecisionID = uuid.NewString()
	if _, code, err := rpc.PostStatus(t.Context(), encode(modified)); err != nil || code != http.StatusConflict {
		t.Fatalf("same nonce changed order decision: %d %v", code, err)
	}
	claim, finish, err := kindidentity.NewDatabasePublicationReader(scope.InstallationID, writer)
	if err != nil {
		t.Fatal(err)
	}
	holder := uuid.NewString()
	pending, err := claim(t.Context(), scope, holder)
	if err != nil || pending == nil || pending.Request != request || pending.Assignment.AssignmentRevision != fact.AssignmentRevision {
		t.Fatalf("wrong claim: %v", err)
	}
	if other, err := claim(t.Context(), scope, uuid.NewString()); err != nil || other != nil {
		t.Fatalf("another holder obtained the claim: %v", err)
	}
	p := base.Data.Pin
	publication := dborderowner.Publication{Key: base.Key, AttemptID: uuid.NewString(), Vault: p.Vault, Enrollment: p.Enrollment.Enrollment,
		Binding:        dborderowner.Binding{SourceID: p.Enrollment.SourceID, LogicalVersion: "initial", Reference: workloaddelivery.Reference{Path: p.Path, Version: "1"}},
		SourceRevision: "1", SourceDigest: base.SourceDigest, EvidenceDigest: base.SourceDigest, PublishedAt: time.Now().UTC().Add(-time.Minute),
		Resources: dborderowner.Resources{ClusterID: "test-cluster", NamespaceUID: uuid.NewString(), DatabaseClusterUID: uuid.NewString(),
			DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()}}
	observed := dborderbridge.NativePublicationObservation{Publication: publication, DecisionID: request.DecisionID, AssignmentID: fact.AssignmentID,
		AssignmentGeneration: fact.AssignmentGeneration, AssignmentRevision: fact.AssignmentRevision,
		WorkloadServiceAccountID: fact.WorkloadServiceAccountID, WorkloadClientID: fact.WorkloadClientID, WALGeneration: fact.WALGeneration,
		ObservedAt: time.Now().UTC(), ValidUntil: request.Deadline, ServerSPKISHA256: authority.openBaoSPKI}
	proof := dborderbridge.NativePublicationConfirmationResponse{Request: request.Publication(), WriterSessionID: holder, Observation: observed}
	actual := kindidentity.DatabasePublicationReadResult{WriterSessionID: holder, Publication: &proof}
	foreign := actual
	foreign.WriterSessionID = uuid.NewString()
	other := proof
	other.WriterSessionID = foreign.WriterSessionID
	foreign.Publication = &other
	if err := finish(t.Context(), request, foreign); err == nil {
		t.Fatal("another writer supplied a result")
	}
	stale := proof
	stale.Observation.ObservedAt = now.Add(-time.Millisecond)
	if err := finish(t.Context(), request, kindidentity.DatabasePublicationReadResult{WriterSessionID: holder, Publication: &stale}); err == nil {
		t.Fatal("the writer accepted a prior result")
	}
	if err := finish(t.Context(), request, actual); err != nil {
		t.Fatal(err)
	}
	result(true)
	revoked.Store(true)
	if _, code, err := rpc.PostStatus(t.Context(), wire); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("revoked assignment returned a stored result: %d %v", code, err)
	}
	revoked.Store(false)
}
