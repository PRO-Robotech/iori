// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/replaceoperation"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestReplaceSpecOperationCanBeReadAfterLostResponse(t *testing.T) {
	const key = "2b7c9765-31f2-4a75-ae88-46e193d32b1c"
	env := store.Environment{Confirmed: true, Address: store.Address{
		EnvironmentID: "ien-0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg", AccountID: "account", ProjectID: "project",
	}}
	actor := access.Actor{SubjectID: "user:writer", ClientID: "original-client"}
	otherAccount := actor
	otherAccount.AccountID = "different-account"
	candidate := replaceoperation.ID(env.Address.EnvironmentID, actor.SubjectID, env.Address.AccountID, key)
	other := replaceoperation.ID(env.Address.EnvironmentID, actor.SubjectID, otherAccount.AccountID, key)
	if candidate == "" || candidate == other {
		t.Fatal("operation identity did not separate the effective accounts")
	}
	repo := &replaceOperationRepository{env: env}
	keys, err := NewPreconditionKeys("fixture", map[string][]byte{"fixture": []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	precondition, err := keys.sign(env.Address, 0)
	if err != nil {
		t.Fatal(err)
	}
	var grants = true
	svc := &Service{repo: repo, preconditions: keys,
		authority: imageRepositoryAuthority{check: func(_ context.Context, _ access.Actor, object, relation string) (bool, error) {
			return grants && object == "iori_environment:"+env.Address.EnvironmentID && relation == writeSpec, nil
		}},
		registration: summaryTestRegistration(func(address store.Address) (bool, error) { return address == env.Address, nil }),
		manifests: imageRepositoryManifestChecker(func(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error) {
			return "", time.Time{}, nil
		}),
		rules: SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1},
	}
	ctx := WithAttempt(t.Context(), actor, "write-request", key, store.PublicAudience)
	read := func(who access.Actor, id string) (*operation.Operation, error) {
		return svc.Operations().Get(WithAttempt(t.Context(), who, "read-request", "", store.PublicAudience), &operation.GetOperationRequest{OperationId: id})
	}
	if _, err := read(actor, candidate); status.Code(err) != codes.NotFound || repo.replaces != 0 {
		t.Fatalf("read before the commit reached a write or produced a receipt: %v", err)
	}
	input := &ioriv1.ReplaceSpecRequest{EnvironmentId: env.Address.EnvironmentID, Input: &ioriv1.ReplaceSpecInput{
		WritePrecondition: precondition, Spec: &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
			ComponentId: "worker", Kind: "worker", Replicas: new(int32(1)), Image: "test.example/repo@sha256:" + strings.Repeat("a", 64),
		}}},
	}}
	if _, err := svc.ReplaceSpec(ctx, input); err != nil {
		t.Fatal(err)
	}
	result, err := read(actor, candidate)
	var receipt ioriv1.ReplaceSpecReceipt
	if err != nil || result.GetId() != candidate || !result.GetDone() || result.GetResponse().UnmarshalTo(&receipt) != nil ||
		receipt.GetRevision() != 1 || receipt.GetResult() != store.ResultSaved || repo.replaces != 1 {
		t.Fatalf("read did not recover the committed operation: %v, %v", result, err)
	}
	otherClient := actor
	otherClient.ClientID = "other-client"
	replay, err := svc.ReplaceSpec(WithAttempt(t.Context(), otherClient, "retry-request", key, store.PublicAudience), input)
	if err != nil || replay.GetId() != candidate || repo.replaces != 1 || repo.receipt.ClientID != actor.ClientID {
		t.Fatalf("OAuth retry changed the first operation: %v, %v", replay, err)
	}
	changed := proto.CloneOf(input)
	changed.Input.Spec.Components[0].Image = "test.example/repo@sha256:" + strings.Repeat("b", 64)
	if _, err := svc.ReplaceSpec(ctx, changed); status.Code(err) != codes.Aborted || repo.replaces != 1 {
		t.Fatalf("the same idempotency key accepted a different declaration: %v", err)
	}
	for _, tc := range []struct {
		who access.Actor
		id  string
	}{
		{actor, other}, {otherAccount, candidate}, {access.Actor{SubjectID: "user:someone-else", ClientID: actor.ClientID}, candidate},
	} {
		if _, err := read(tc.who, tc.id); status.Code(err) != codes.NotFound {
			t.Fatalf("operation lookup crossed its identity scope: %v", err)
		}
	}
	grants = false
	if _, err := read(actor, candidate); err == nil || repo.replaces != 1 {
		t.Fatalf("revoked caller got a receipt or caused a write: %v", err)
	}
	t.Run("assignment_conflict_on_first_job", func(t *testing.T) {
		grants = true
		repo.replaceErr = store.ErrAssignmentConflict
		job := proto.CloneOf(input)
		component := job.Input.Spec.Components[0]
		component.Kind, component.Replicas, component.RunKey = "job", nil, proto.String("first")
		next := WithAttempt(t.Context(), actor, "job-request", "f3fd6078-6d70-4a07-93fe-b35061be932a", store.PublicAudience)
		result, err := svc.ReplaceSpec(next, job)
		if result != nil || !apierror.IsAssignmentConflict(status.Convert(err)) || repo.replaces != 2 || repo.receipt.ID != candidate {
			t.Fatalf("first Job against a conflicting assignment returned %v (%v)", result, err)
		}
	})
}

type replaceOperationRepository struct {
	Repository
	env        store.Environment
	receipt    *store.Receipt
	replaces   int
	replaceErr error
}

func (r *replaceOperationRepository) GetEnvironment(context.Context, string) (store.Environment, error) {
	return r.env, nil
}

func (r *replaceOperationRepository) FindReceipt(_ context.Context, address store.Address, subject, key, owner string) (*store.Receipt, error) {
	if r.receipt != nil && r.receipt.Address == address && r.receipt.SubjectID == subject && r.receipt.Key == key {
		if r.receipt.OwnerAccountID != owner {
			return nil, store.ErrNotFound
		}
		return r.receipt, nil
	}
	return nil, nil
}

func (r *replaceOperationRepository) Replace(_ context.Context, request store.ReplaceRequest, decide func(*store.Snapshot, *store.Receipt) (store.Decision, error)) (*store.Receipt, error) {
	r.replaces++
	decision, err := decide(nil, nil)
	if err != nil {
		return nil, err
	}
	if r.replaceErr != nil {
		return nil, r.replaceErr
	}
	r.receipt = &store.Receipt{
		ID: request.OperationID, Key: request.Key, RPC: store.ReplaceSpecRPC, Result: store.ResultSaved, Revision: 1,
		Address: request.Address, SubjectID: request.SubjectID, ClientID: request.ClientID, OwnerAccountID: request.OwnerAccountID,
		RuleVersion: decision.RuleVersion, RequestHash: decision.RequestHash, CommittedAt: time.Now().UTC(),
	}
	return r.receipt, nil
}

func (r *replaceOperationRepository) LocateReceipt(_ context.Context, id string) (*store.ReceiptScope, error) {
	if r.receipt == nil || r.receipt.ID != id {
		return nil, nil
	}
	return &store.ReceiptScope{ID: id, SubjectID: r.receipt.SubjectID, ClientID: r.receipt.ClientID, RPC: r.receipt.RPC,
		Audience: store.PublicAudience, Address: r.receipt.Address, OwnerAccountID: r.receipt.OwnerAccountID}, nil
}

func (r *replaceOperationRepository) GetReceipt(_ context.Context, id string) (*store.Receipt, error) {
	if r.receipt == nil || r.receipt.ID != id {
		return nil, nil
	}
	return r.receipt, nil
}
