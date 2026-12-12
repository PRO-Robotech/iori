// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllerreport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/controllerreport"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

const (
	controllerID = "controller-installed"
	accountID    = "controller-account"
	environment  = "ien-0123456789abcdefg"
	serverURI    = "spiffe://iori.test/private-controller-api"
	clientURI    = "spiffe://controller.test/reporter"
	audience     = "iori:private-controller"
	reportKey    = "Same.Bytes_012345~"
)

func TestReportClientPreservesRequestKeyAndOperation(t *testing.T) {
	barrier, observation := testRequests()
	barrierOp := testOperation(t, barrierReceipt(barrier))
	statusOp := testOperation(t, statusReceipt(observation))
	config, calls := serve(t, tls.RequireAndVerifyClientCert, func(_ context.Context, method string) (*operation.Operation, error) {
		switch method {
		case ioriv1.InternalControllerService_ReportAssignmentBarrier_FullMethodName:
			return barrierOp, nil
		case ioriv1.InternalControllerService_ReportStatus_FullMethodName:
			return statusOp, nil
		default:
			return nil, status.Error(codes.Unimplemented, "unexpected RPC")
		}
	})
	first, second := testToken(audience, "first"), testToken(audience, "second")
	var reads atomic.Int32
	config.Credential = func(ctx context.Context) (string, error) {
		incoming, _ := metadata.FromIncomingContext(ctx)
		outgoing, _ := metadata.FromOutgoingContext(ctx)
		if len(incoming) != 0 || len(outgoing) != 0 {
			return "", errors.New("caller metadata reached the credential reader")
		}
		if reads.Add(1) == 1 {
			return first, nil
		}
		return second, nil
	}
	client, err := controllerclient.OpenReporter(controllerclient.Config(config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer ignored"))
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer ignored",
		"idempotency-key", "unrelated-first-key", "idempotency-key", "unrelated-second-key", "x-forwarded-for", "127.0.0.2"))
	if op, err := client.ReportAssignmentBarrier(ctx, barrier, reportKey); err != nil || !proto.Equal(op, barrierOp) {
		t.Fatalf("barrier operation = %v, error = %v", op, err)
	}
	assertCall(t, calls, ioriv1.InternalControllerService_ReportAssignmentBarrier_FullMethodName, barrier, first)
	if op, err := client.ReportStatus(ctx, observation, reportKey); err != nil || !proto.Equal(op, statusOp) {
		t.Fatalf("status operation = %v, error = %v", op, err)
	}
	assertCall(t, calls, ioriv1.InternalControllerService_ReportStatus_FullMethodName, observation, second)
	if reads.Load() != 2 || len(calls) != 0 {
		t.Fatal("each explicit report must use one rotating credential and one RPC")
	}
}

func TestReportClientRejectsUnsafeAuthenticationAndInvalidKey(t *testing.T) {
	_, request := testRequests()
	for _, test := range []struct {
		name    string
		auth    tls.ClientAuthType
		peerURI string
		aud     string
		key     string
		code    codes.Code
		reads   int32
	}{
		{"wrong server pin", tls.RequireAndVerifyClientCert, "spiffe://iori.test/other", audience, reportKey, codes.Unavailable, 0},
		{"no mTLS requested", tls.NoClientCert, serverURI, audience, reportKey, codes.Unavailable, 0},
		{"wrong token audience", tls.RequireAndVerifyClientCert, serverURI, "iori:public", reportKey, codes.Unauthenticated, 1},
		{"invalid key", tls.RequireAndVerifyClientCert, serverURI, audience, reportKey + " ", codes.InvalidArgument, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, calls := serve(t, test.auth, func(context.Context, string) (*operation.Operation, error) { return nil, nil })
			config.PeerURI = test.peerURI
			var reads atomic.Int32
			token := testToken(test.aud, "token")
			config.Credential = func(context.Context) (string, error) {
				reads.Add(1)
				return token, nil
			}
			op, err := open(t, config).ReportStatus(t.Context(), request, test.key)
			if op != nil || status.Code(err) != test.code || reads.Load() != test.reads || len(calls) != 0 {
				t.Fatalf("result = %v, error = %v, credential reads = %d, RPC calls = %d", op, err, reads.Load(), len(calls))
			}
		})
	}
}

func TestControllerConnectionsKeepSeparateRPCAllowLists(t *testing.T) {
	_, request := testRequests()
	for _, access := range []controllertransport.Access{controllertransport.ReadTarget, controllertransport.WriteReports} {
		config, calls := serve(t, tls.RequireAndVerifyClientCert, func(context.Context, string) (*operation.Operation, error) { return nil, nil })
		var reads atomic.Int32
		token := testToken(audience, "separate")
		config.Credential = func(context.Context) (string, error) {
			reads.Add(1)
			return token, nil
		}
		conn, err := controllertransport.Open(config, access)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		peer := ioriv1.NewInternalControllerServiceClient(conn)
		ctx, cancel := context.WithTimeout(t.Context(), config.Timeout)
		if access == controllertransport.ReadTarget {
			_, err = peer.ReportStatus(ctx, request)
		} else {
			_, err = peer.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: environment})
		}
		cancel()
		if status.Code(err) != codes.Unauthenticated || reads.Load() != 0 || len(calls) != 0 {
			t.Fatalf("access %d crossed its RPC boundary: %v", access, err)
		}
	}
}

func TestReportClientRejectsInexactReceipts(t *testing.T) {
	barrier, observation := testRequests()
	wrongRevision, wrongSequence := statusReceipt(observation), statusReceipt(observation)
	wrongRevision.SpecRevision++
	wrongSequence.Sequence++
	for _, test := range []struct {
		name string
		body reportReceipt
		edit func(*operation.Operation)
	}{
		{"wrong receipt type", barrierReceipt(barrier), nil},
		{"wrong revision", wrongRevision, nil},
		{"wrong sequence", wrongSequence, nil},
		{"wrong actor", statusReceipt(observation), func(op *operation.Operation) { op.PrincipalId = "other-controller" }},
		{"wrong committed time", statusReceipt(observation), func(op *operation.Operation) { op.ModifiedAt.Seconds++ }},
		{"unfinished operation", statusReceipt(observation), func(op *operation.Operation) { op.Done = false }},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := testOperation(t, test.body)
			if test.edit != nil {
				test.edit(reply)
			}
			config, _ := serve(t, tls.RequireAndVerifyClientCert, func(context.Context, string) (*operation.Operation, error) { return reply, nil })
			if op, err := open(t, config).ReportStatus(t.Context(), observation, reportKey); op != nil || status.Code(err) != codes.DataLoss {
				t.Fatalf("operation = %v, error = %v", op, err)
			}
		})
	}
	t.Run("barrier receipt for another environment", func(t *testing.T) {
		receipt := barrierReceipt(barrier)
		receipt.Address.EnvironmentId = "ien-0123456789abcdefh"
		op := testOperation(t, receipt)
		config, _ := serve(t, tls.RequireAndVerifyClientCert, func(context.Context, string) (*operation.Operation, error) { return op, nil })
		if op, err := open(t, config).ReportAssignmentBarrier(t.Context(), barrier, reportKey); op != nil || status.Code(err) != codes.DataLoss {
			t.Fatalf("operation = %v, error = %v", op, err)
		}
	})
}

func TestReportClientKeepsTypedRejectionAndCancellation(t *testing.T) {
	_, request := testRequests()
	t.Run("typed rejection", func(t *testing.T) {
		const raw = "private peer diagnostic"
		config, _ := serve(t, tls.RequireAndVerifyClientCert, func(context.Context, string) (*operation.Operation, error) {
			return nil, apierror.Detail(codes.PermissionDenied, "FORBIDDEN_ACTION", raw, "request_access", false)
		})
		op, err := open(t, config).ReportStatus(t.Context(), request, reportKey)
		result := status.Convert(err)
		if op != nil || result.Code() != codes.PermissionDenied || strings.Contains(result.Message(), raw) || len(result.Details()) != 1 {
			t.Fatalf("operation = %v, error = %v", op, err)
		}
		info, ok := result.Details()[0].(*errdetails.ErrorInfo)
		if !ok || info.GetDomain() != apierror.Domain || info.GetReason() != "FORBIDDEN_ACTION" {
			t.Fatal("typed access error was lost")
		}
	})
	t.Run("in-flight cancellation", func(t *testing.T) {
		config, calls := serve(t, tls.RequireAndVerifyClientCert, func(ctx context.Context, _ string) (*operation.Operation, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		client := open(t, config)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := client.ReportStatus(ctx, request, reportKey)
			result <- err
		}()
		select {
		case <-calls:
		case <-time.After(5 * time.Second):
			t.Fatal("report did not reach the peer")
		}
		cancel()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("report did not return after cancellation")
		}
	})
}

type reportCall struct {
	method, clientURI string
	body              proto.Message
	headers           metadata.MD
}

func assertCall(t *testing.T, calls <-chan reportCall, method string, args proto.Message, token string) {
	t.Helper()
	select {
	case got := <-calls:
		key, auth := got.headers.Get("idempotency-key"), got.headers.Get("authorization")
		if got.method != method || !proto.Equal(got.body, args) || got.clientURI != clientURI ||
			len(key) != 1 || key[0] != reportKey || len(auth) != 1 || auth[0] != "Bearer "+token ||
			len(got.headers.Get("x-forwarded-for")) != 0 {
			t.Fatal("report changed its request, credentials or idempotency metadata")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("report did not reach the peer")
	}
}

func testRequests() (*ioriv1.ReportAssignmentBarrierRequest, *ioriv1.ReportStatusRequest) {
	at := timestamppb.New(time.Now().Truncate(time.Millisecond))
	barrier := &ioriv1.BarrierRequest{AssignmentGeneration: 3, DesiredRevision: proto.Int64(7), ObservedAt: at,
		ProtectedTargetsDigest: "sha256:" + strings.Repeat("a", 64), Proofs: []*ioriv1.FenceProof{{
			Target: &ioriv1.FenceTarget{Kind: "workloads", TargetId: "target"}, Mechanism: "fenced_at_owner",
			EvidenceRef: "evidence", Attestation: "opaque.synthetic.proof",
		}}}
	report := &ioriv1.StatusReport{AssignmentGeneration: 3, SpecRevision: 7, Sequence: 9, ObservedAt: at,
		Components: []*ioriv1.ComponentObservation{{ComponentId: "web", Kind: "web", State: "pending"}}}
	return &ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: environment, Barrier: barrier},
		&ioriv1.ReportStatusRequest{EnvironmentId: environment, Report: report}
}

func address() *ioriv1.EnvironmentAddress {
	return &ioriv1.EnvironmentAddress{EnvironmentId: environment, ApplicationId: "iap-0123456789abcdefg",
		AccountId: "environment-account", ProjectId: "project"}
}

func barrierReceipt(request *ioriv1.ReportAssignmentBarrierRequest) *ioriv1.BarrierReceipt {
	return &ioriv1.BarrierReceipt{Address: address(), CommittedAt: request.Barrier.ObservedAt,
		AssignmentGeneration: request.Barrier.AssignmentGeneration, Result: "activated"}
}

func statusReceipt(request *ioriv1.ReportStatusRequest) *ioriv1.StatusReceipt {
	return &ioriv1.StatusReceipt{Address: address(), CommittedAt: request.Report.ObservedAt,
		AssignmentGeneration: request.Report.AssignmentGeneration, SpecRevision: request.Report.SpecRevision,
		Sequence: request.Report.Sequence, Result: "accepted_history"}
}

type reportReceipt interface {
	proto.Message
	GetCommittedAt() *timestamppb.Timestamp
}

func testOperation(t *testing.T, body reportReceipt) *operation.Operation {
	t.Helper()
	payload, err := anypb.New(body)
	if err != nil {
		t.Fatal(err)
	}
	at := body.GetCommittedAt()
	return &operation.Operation{Id: ids.NewID("ior"), Done: true, CreatedAt: proto.CloneOf(at), ModifiedAt: proto.CloneOf(at),
		PrincipalType: "service_account", PrincipalId: controllerID, CreatedBy: controllerID,
		Result: &operation.Operation_Response{Response: payload}}
}

func open(t *testing.T, config controllerreport.Config) *controllerreport.Client {
	t.Helper()
	client, err := controllerreport.Open(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func serve(t *testing.T, auth tls.ClientAuthType, respond func(context.Context, string) (*operation.Operation, error)) (controllerreport.Config, <-chan reportCall) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	root := cert(t, tls.Certificate{}, "", 1)
	pool := x509.NewCertPool()
	pool.AddCert(root.Leaf)
	serverCert, clientCert := cert(t, root, serverURI, 2), cert(t, root, clientURI, 3)
	calls := make(chan reportCall, 4)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, ClientAuth: auth, ClientCAs: pool, Certificates: []tls.Certificate{serverCert},
	})), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		call := reportCall{method: info.FullMethod, body: req.(proto.Message), headers: md.Copy()}
		if caller, ok := peer.FromContext(ctx); ok {
			if tlsInfo, ok := caller.AuthInfo.(credentials.TLSInfo); ok && len(tlsInfo.State.VerifiedChains) == 1 {
				call.clientURI = tlsInfo.State.VerifiedChains[0][0].URIs[0].String()
			}
		}
		calls <- call
		return respond(ctx, info.FullMethod)
	}))
	ioriv1.RegisterInternalControllerServiceServer(server, &ioriv1.UnimplementedInternalControllerServiceServer{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	token := testToken(audience, "default")
	return controllerreport.Config{Origin: "https://" + listener.Addr().String(), PeerURI: serverURI, RootCAs: pool,
		ControllerID: controllerID, AccountID: accountID, PrivateAudience: audience, ClientCertificate: clientCert,
		Timeout: 2 * time.Second, Credential: func(context.Context) (string, error) { return token, nil }}, calls
}

func cert(t *testing.T, parent tls.Certificate, rawURI string, serial int64) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}
	if parent.Leaf == nil {
		template.IsCA, template.BasicConstraintsValid, template.KeyUsage = true, true, x509.KeyUsageCertSign
		parent = tls.Certificate{Leaf: template, PrivateKey: private}
	} else {
		uri, err := url.Parse(rawURI)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{uri}
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.Leaf, public, parent.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Leaf: leaf, PrivateKey: private, Certificate: [][]byte{der}}
}

func testToken(aud, signature string) string {
	claims := `{"sub":"` + controllerID + `","kaname_principal_id":"` + controllerID + `","kaname_principal_type":"service_account",` +
		`"kaname_account_id":"` + accountID + `","kaname_active_account":"` + accountID + `","aud":"` + aud + `"}`
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"EdDSA"}`)) + "." + encode([]byte(claims)) + "." + encode([]byte(signature))
}
