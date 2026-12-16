// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"net"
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
	peers := newTestPeers(t, "")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(peers.server)))
	checker := &effectIAMFixture{t: t}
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
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "unrelated-bearer", "x-untrusted", "other"))
	const (
		subject = "user:alice"
		object  = "iori_secret:ise-0123456789abcdefg"
	)
	for _, want := range []bool{true, false} {
		allowed, err := reader.CheckSubject(ctx, subject, object, "v_readsecretvalue")
		if err != nil || allowed != want {
			t.Fatalf("current IAM decision = %t, %v, want %t", allowed, err, want)
		}
	}
	if allowed, err := reader.CheckSubject(ctx, subject, object, "v_readsecretvalue"); allowed || err != access.ErrUnavailable {
		t.Fatalf("broken current IAM returned a decision: %t, %v", allowed, err)
	}
	if allowed, err := reader.CheckSubject(ctx, subject, object, "v_createconfig"); allowed || err != access.ErrUnavailable ||
		checker.calls.Load() != 3 {
		t.Fatalf("unsupported effect verb reached Kaname: %t, %v", allowed, err)
	}
}

type effectIAMFixture struct {
	iamv1.UnimplementedInternalIAMServiceServer
	t     *testing.T
	calls atomic.Int32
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
	if req.GetSubjectId() != "user:alice" || req.GetObject() != "iori_secret:ise-0123456789abcdefg" ||
		req.GetRelation() != "v_readsecretvalue" || req.GetTraceId() == "" || req.GetConsistency() != iamv1.CheckRequest_HIGHER_CONSISTENCY {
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
