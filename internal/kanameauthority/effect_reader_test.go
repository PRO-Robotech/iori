// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
)

func TestEffectReaderUsesFreshOrdinaryIAMCheck(t *testing.T) {
	checker := &effectIAMFixture{t: t, subject: "user:alice", object: "iori_secret:ise-0123456789abcdefg", relation: "v_readsecretvalue"}
	reader := openEffectReaderFixture(t, checker)
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "unrelated-bearer", "x-untrusted", "other"))
	for _, want := range []bool{true, false} {
		allowed, err := reader.CheckSubject(ctx, checker.subject, checker.object, checker.relation)
		if err != nil || allowed != want {
			t.Fatalf("current IAM decision = %t, %v, want %t", allowed, err, want)
		}
	}
	if allowed, err := reader.CheckSubject(ctx, checker.subject, checker.object, checker.relation); allowed || err != access.ErrUnavailable {
		t.Fatalf("broken current IAM returned a decision: %t, %v", allowed, err)
	}
	if allowed, err := reader.CheckSubject(ctx, checker.subject, checker.object, "v_createconfig"); allowed || err != access.ErrUnavailable ||
		checker.calls.Load() != 3 {
		t.Fatalf("unsupported effect verb reached Kaname: %t, %v", allowed, err)
	}
}

func TestEffectReaderRechecksTheExactHumanDatabaseMigrationGrant(t *testing.T) {
	checker := &effectIAMFixture{t: t, subject: "user:usr00000000000000001",
		object: "iori_database:db-" + strings.Repeat("a", 64), relation: "v_migratedatabase"}
	reader := openEffectReaderFixture(t, checker)
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "unrelated-bearer", "x-untrusted", "other"))
	for _, want := range []bool{true, false} {
		allowed, err := reader.CheckDatabaseMigrationSubject(ctx, checker.subject, checker.object, checker.relation)
		if err != nil || allowed != want {
			t.Fatalf("current migration grant = %t, %v, want %t", allowed, err, want)
		}
	}
	for _, tc := range []struct{ subject, object, relation string }{
		{"service_account:sva00000000000000001", checker.object, checker.relation},
		{checker.subject, "iori_database:*", checker.relation},
		{checker.subject, checker.object, "v_usedatabase"},
	} {
		if allowed, err := reader.CheckDatabaseMigrationSubject(ctx, tc.subject, tc.object, tc.relation); allowed || err != access.ErrUnavailable {
			t.Fatalf("invalid migration question survived the reader: %t, %v", allowed, err)
		}
	}
	if allowed, err := reader.CheckSubject(ctx, checker.subject, checker.object, checker.relation); allowed || err != access.ErrUnavailable ||
		checker.calls.Load() != 2 {
		t.Fatalf("the general reader forwarded the migration permission: %t, %v", allowed, err)
	}
}

func openEffectReaderFixture(t *testing.T, checker *effectIAMFixture) *EffectReader {
	t.Helper()
	peers := newTestPeers(t, "")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(peers.server)))
	iamv1.RegisterInternalIAMServiceServer(server, checker)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	peer := peers.exchange
	peer.Address = listener.Addr().String()
	reader, err := OpenEffectReader(peer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader
}

type effectIAMFixture struct {
	iamv1.UnimplementedInternalIAMServiceServer
	t                         *testing.T
	subject, object, relation string
	calls                     atomic.Int32
}

func TestEffectQuestionRequiresExactWorkloadEnvironment(t *testing.T) {
	if !validEffectQuestion("iori_environment:ien-00000000000000001", "v_readcontrollertarget") {
		t.Fatal("the native workload controller permission was not forwarded to IAM")
	}
	for _, object := range []string{"iori_environment:*", "iori_application:iap-00000000000000001", "project:prj00000000000000001"} {
		if validEffectQuestion(object, "v_readcontrollertarget") {
			t.Fatalf("effect reader accepted a different workload resource %s", object)
		}
	}
}

func (f *effectIAMFixture) Check(ctx context.Context, req *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	assertCaller(f.t, ctx, fixtureExchangeURI)
	if req.GetSubjectId() != f.subject || req.GetObject() != f.object ||
		req.GetRelation() != f.relation || req.GetTraceId() == "" || req.GetConsistency() != iamv1.CheckRequest_HIGHER_CONSISTENCY {
		f.t.Error("effect reader sent a different IAM question")
	}
	switch f.calls.Add(1) {
	case 1:
		return &iamv1.CheckResponse{Allowed: true}, nil
	case 2:
		return &iamv1.CheckResponse{Allowed: false}, nil
	default:
		return nil, status.Error(codes.Unavailable, fixtureSensitive)
	}
}
