// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

const (
	environmentID = "ien-0123456789abcdefg"
	serverURI     = "spiffe://iori.test/private-controller-api"
	controllerURI = "spiffe://controller.test/executor"
	controllerID  = "controller-installed"
	accountID     = "account-installed"
	audience      = "iori:private-controller"
)

func TestGetTargetUsesOnlyTheRotatingControllerCredential(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	first := testJWT(t, testClaims(audience), "first")
	second := testJWT(t, testClaims([]string{audience, "other"}), "second")
	var issued atomic.Int32
	fixture.config.Credential = func(ctx context.Context) (string, error) {
		incoming, _ := metadata.FromIncomingContext(ctx)
		outgoing, _ := metadata.FromOutgoingContext(ctx)
		if len(incoming) != 0 || len(outgoing) != 0 {
			return "", errors.New("caller metadata reached the credential source")
		}
		if issued.Add(1) == 1 {
			return first, nil
		}
		return second, nil
	}
	client := open(t, fixture.config)
	claimController, claimAccount := client.BoundController()
	if claimController != controllerID || claimAccount != accountID {
		t.Fatal("client did not bind the configured controller and account")
	}

	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer synthetic.worker"))
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"authorization", "Bearer synthetic.user", "idempotency-key", "synthetic-key", "x-forwarded-for", "127.0.0.2",
	))
	for _, token := range []string{first, second} {
		response, err := client.GetTarget(ctx, environmentID)
		if err != nil || !proto.Equal(response, validTarget()) {
			t.Fatalf("GetTarget did not return the scoped target: %v", err)
		}
		request := <-fixture.requests
		if request.method != ioriv1.InternalControllerService_GetTarget_FullMethodName ||
			!proto.Equal(request.request, &ioriv1.GetTargetRequest{EnvironmentId: environmentID}) {
			t.Fatal("an unexpected RPC or request was sent")
		}
		if len(request.auth) != 1 || request.auth[0] != "Bearer "+token || request.otherMetadata {
			t.Fatal("the RPC did not carry only the original current controller token")
		}
		if request.clientURI != controllerURI {
			t.Fatal("the RPC did not present the dedicated controller identity")
		}
	}
	if issued.Load() != 2 {
		t.Fatal("rotation source was not called once per GetTarget")
	}
}

func TestPublicReaderListsOnlyWithItsCoordinatorCredential(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	pageToken := "opaque-page"
	projectID := "project-a"
	request := &ioriv1.ListTargetsRequest{ProjectId: projectID, PageSize: proto.Int32(3), PageToken: &pageToken}
	target := validTarget()
	target.Target.Address.ProjectId = projectID
	target.Target.Address.AccountId = "account-of-project"
	target.Target.Address.ApplicationId = "iap-0123456789abcdefg"
	expected := &ioriv1.ListTargetsResponse{
		Targets: []*ioriv1.ControllerTargetSummary{target.Target}, NextPageToken: proto.String("opaque-next"),
	}
	fixture.reply.Store(&testReply{target: target, list: expected})
	reader, err := controllerclient.OpenReader(controllerclient.Config(fixture.config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer other", "idempotency-key", "other-key"))
	page, err := reader.ListTargets(ctx, request)
	if err != nil || !proto.Equal(page, expected) || len(fixture.requests) != 1 {
		t.Fatalf("coordinator did not receive the requested page: %v", err)
	}
	sent := <-fixture.requests
	if sent.method != ioriv1.InternalControllerService_ListTargets_FullMethodName ||
		!proto.Equal(sent.request, request) || len(sent.auth) != 1 ||
		sent.auth[0] != "Bearer "+testJWT(t, testClaims(audience), "default") ||
		sent.otherMetadata || sent.clientURI != controllerURI {
		t.Fatal("ListTargets did not use the exact request and its dedicated mTLS credential")
	}
	got, err := reader.GetTarget(ctx, environmentID)
	if err != nil || !proto.Equal(got, target) || len(fixture.requests) != 1 {
		t.Fatalf("coordinator could not fetch the listed Environment: %v", err)
	}
	<-fixture.requests

	otherAccount := proto.CloneOf(target.Target)
	otherAccount.Address.AccountId = "account-other"
	otherAccount.Address.EnvironmentId = "ien-0123456789abcdefh"
	fixture.reply.Store(&testReply{list: &ioriv1.ListTargetsResponse{
		Targets: []*ioriv1.ControllerTargetSummary{target.Target, otherAccount},
	}})
	if page, err = reader.ListTargets(ctx, request); page != nil || status.Code(err) != codes.DataLoss {
		t.Fatalf("ListTargets accepted a different Account in the same Project page: %v", err)
	}
	<-fixture.requests

	wrongProject := validTarget().Target
	wrongProject.Address.ProjectId = "project-b"
	fixture.reply.Store(&testReply{list: &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{wrongProject}}})
	if page, err = reader.ListTargets(ctx, request); page != nil || status.Code(err) != codes.DataLoss {
		t.Fatalf("ListTargets accepted a target in another Project: %v", err)
	}
	<-fixture.requests

	var deniedReads atomic.Int32
	effectConfig := fixture.config
	effectConfig.Credential = func(ctx context.Context) (string, error) {
		deniedReads.Add(1)
		return fixture.config.Credential(ctx)
	}
	effectConn, err := controllertransport.Open(effectConfig, controllertransport.ReadTarget)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = effectConn.Close() })
	_, err = ioriv1.NewInternalControllerServiceClient(effectConn).ListTargets(ctx, request)
	if status.Code(err) != codes.Unauthenticated || deniedReads.Load() != 0 || len(fixture.requests) != 0 {
		t.Fatalf("effect-owner transport allowed a listing or exposed its credential: %v", err)
	}
}

func TestAssignedProjectDiscoveryUsesOnlyItsCoordinatorCredential(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	request := &ioriv1.ListAssignedProjectsRequest{PageSize: proto.Int32(3), PageToken: proto.String("opaque-page")}
	expected := &ioriv1.ListAssignedProjectsResponse{NextPageToken: proto.String("opaque-next")}
	fixture.reply.Store(&testReply{projects: expected})
	reader, err := controllerclient.OpenAccountReader(controllerclient.Config(fixture.config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer other", "idempotency-key", "other-key"))
	page, err := reader.ListAssignedProjects(ctx, request)
	if err != nil || !proto.Equal(page, expected) || len(fixture.requests) != 1 {
		t.Fatalf("coordinator did not receive the requested project page: %v", err)
	}
	sent := <-fixture.requests
	if sent.method != ioriv1.InternalControllerService_ListAssignedProjects_FullMethodName ||
		!proto.Equal(sent.request, request) || len(sent.auth) != 1 ||
		sent.auth[0] != "Bearer "+testJWT(t, testClaims(audience), "default") ||
		sent.otherMetadata || sent.clientURI != controllerURI {
		t.Fatal("ListAssignedProjects did not use only the original controller credential and mTLS identity")
	}

	for _, access := range []controllertransport.Access{controllertransport.ReadTarget, controllertransport.WriteReports} {
		var deniedReads atomic.Int32
		cfg := fixture.config
		cfg.Credential = func(ctx context.Context) (string, error) {
			deniedReads.Add(1)
			return fixture.config.Credential(ctx)
		}
		conn, err := controllertransport.Open(cfg, access)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_, err = ioriv1.NewInternalControllerServiceClient(conn).ListAssignedProjects(ctx, request)
		if status.Code(err) != codes.Unauthenticated || deniedReads.Load() != 0 || len(fixture.requests) != 0 {
			t.Fatalf("transport profile %v allowed project discovery: %v", access, err)
		}
	}
}

func TestPublicReaderRetainsTypedRetryInstructions(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	retry := &errdetails.RetryInfo{RetryDelay: durationpb.New(time.Second)}
	reason := &errdetails.ErrorInfo{Reason: "RATE_LIMITED", Domain: "iori.kacho.cloud"}
	failure, err := status.New(codes.ResourceExhausted, "private peer message").WithDetails(retry, reason)
	if err != nil {
		t.Fatal(err)
	}
	fixture.reply.Store(&testReply{err: failure.Err()})
	client, err := controllerclient.OpenReader(controllerclient.Config(fixture.config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	_, listErr := client.ListTargets(t.Context(), &ioriv1.ListTargetsRequest{ProjectId: "project-a"})
	_, getErr := client.GetTarget(t.Context(), environmentID)
	expected := failure.Proto().GetDetails()
	for _, readErr := range []error{listErr, getErr} {
		result := status.Convert(readErr)
		details := result.Proto().GetDetails()
		if result.Code() != codes.ResourceExhausted || strings.Contains(result.Message(), "private peer message") ||
			len(details) != 2 || !proto.Equal(details[0], expected[0]) || !proto.Equal(details[1], expected[1]) {
			t.Fatalf("public read did not safely preserve the typed quota error: %v", readErr)
		}
	}
}

func TestGetTargetRejectsUntrustedOrOneWayTLSBeforeReadingCredentials(t *testing.T) {
	for _, test := range []struct {
		name       string
		clientAuth tls.ClientAuthType
		change     func(*testing.T, *controllertarget.Config)
	}{
		{name: "wrong server URI", clientAuth: tls.RequireAndVerifyClientCert, change: func(_ *testing.T, cfg *controllertarget.Config) {
			cfg.PeerURI = "spiffe://iori.test/other-service"
		}},
		{name: "wrong server CA", clientAuth: tls.RequireAndVerifyClientCert, change: func(t *testing.T, cfg *controllertarget.Config) {
			cfg.RootCAs = certPool(newAuthority(t).Leaf)
		}},
		{name: "server did not request mTLS", clientAuth: tls.NoClientCert, change: func(*testing.T, *controllertarget.Config) {}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransportFixture(t, test.clientAuth)
			test.change(t, &fixture.config)
			token := testJWT(t, testClaims(audience), "tls-bound")
			var issued atomic.Int32
			fixture.config.Credential = func(context.Context) (string, error) {
				issued.Add(1)
				return token, nil
			}
			response, err := open(t, fixture.config).GetTarget(t.Context(), environmentID)
			if response != nil || status.Code(err) != codes.Unavailable || issued.Load() != 0 || len(fixture.requests) != 0 {
				t.Fatalf("failed TLS boundary allowed a credential read or authority result: %v", err)
			}
		})
	}
}

func TestGetTargetRejectsCredentialErrorsWithoutLeakingTokens(t *testing.T) {
	previousToken := testJWT(t, testClaims(audience), "previous")
	for _, test := range []struct {
		name  string
		token string
		err   error
		code  codes.Code
	}{
		{name: "source failed with previous token", token: previousToken, err: errors.New(previousToken), code: codes.Unavailable},
		{name: "empty", code: codes.Unauthenticated},
		{name: "embedded authorization", token: "Bearer " + previousToken, code: codes.Unauthenticated},
		{name: "header control", token: previousToken + "\r\n", code: codes.Unauthenticated},
		{name: "overlong", token: previousToken + strings.Repeat("A", 16<<10), code: codes.Unauthenticated},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
			fixture.config.Credential = func(context.Context) (string, error) { return test.token, test.err }
			client := open(t, fixture.config)
			response, err := client.GetTarget(t.Context(), environmentID)
			if response != nil || status.Code(err) != test.code || strings.Contains(err.Error(), previousToken) || len(fixture.requests) != 0 {
				t.Fatal("credential failure was not contained by the transport")
			}
		})
	}
}

func TestGetTargetRejectsCredentialFromAnotherControllerOrAudience(t *testing.T) {
	for _, test := range []struct {
		claim string
		value any
	}{
		{"sub", "other-controller"},
		{"kaname_principal_id", "other-controller"},
		{"kaname_principal_type", "user"},
		{"kaname_account_id", "other-account"},
		{"kaname_active_account", "other-account"},
		{"aud", "public"},
		{"aud", []string{"other"}},
		{"aud", []any{audience, 1}},
	} {
		t.Run(test.claim+"="+mustMarshalString(t, test.value), func(t *testing.T) {
			fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
			claims := testClaims(audience)
			claims[test.claim] = test.value
			token := testJWT(t, claims, "wrong-scope")
			fixture.config.Credential = func(context.Context) (string, error) { return token, nil }
			response, err := open(t, fixture.config).GetTarget(t.Context(), environmentID)
			if response != nil || status.Code(err) != codes.Unauthenticated || strings.Contains(err.Error(), token) || len(fixture.requests) != 0 {
				t.Fatal("a different credential reached the private Iori RPC")
			}
		})
	}

	t.Run("duplicate claim", func(t *testing.T) {
		fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
		claims := mustMarshalString(t, testClaims(audience))
		payload := strings.TrimSuffix(claims, "}") + `,"sub":"controller-installed"}`
		token := compactJWT(payload, "duplicate")
		fixture.config.Credential = func(context.Context) (string, error) { return token, nil }
		response, err := open(t, fixture.config).GetTarget(t.Context(), environmentID)
		if response != nil || status.Code(err) != codes.Unauthenticated || len(fixture.requests) != 0 {
			t.Fatal("ambiguous identity reached the private Iori RPC")
		}
	})
}

func TestGetTargetRejectsBadScopeAndRedactsPeerErrors(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	client := open(t, fixture.config)
	sensitiveMessage := testJWT(t, testClaims(audience), "remote-message")
	response, err := client.GetTarget(t.Context(), "invalid")
	if response != nil || status.Code(err) != codes.InvalidArgument || len(fixture.requests) != 0 {
		t.Fatalf("invalid scope reached the peer: %v", err)
	}
	wrongTarget := validTarget()
	wrongTarget.Target.Address.EnvironmentId = "ien-0123456789abcdefh"
	fixture.reply.Store(&testReply{target: wrongTarget})
	response, err = client.GetTarget(t.Context(), environmentID)
	if response != nil || status.Code(err) != codes.DataLoss {
		t.Fatalf("mismatched reply was accepted: %v", err)
	}
	fixture.reply.Store(&testReply{err: status.Error(codes.PermissionDenied, sensitiveMessage)})
	response, err = client.GetTarget(t.Context(), environmentID)
	if response != nil || status.Code(err) != codes.PermissionDenied || strings.Contains(err.Error(), sensitiveMessage) {
		t.Fatal("peer error lost its code or disclosed raw text")
	}
	fixture.reply.Store(&testReply{err: status.Error(codes.Unavailable, sensitiveMessage)})
	response, err = client.GetTarget(t.Context(), environmentID)
	if response != nil || status.Code(err) != codes.Unavailable || len(fixture.requests) != 3 {
		t.Fatalf("unavailable RPC was retried: %v", err)
	}
}

func TestGetTargetHonorsCancellationAndCredentialDeadline(t *testing.T) {
	t.Run("caller cancels in-flight RPC", func(t *testing.T) {
		fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
		fixture.reply.Store(&testReply{wait: true})
		client := open(t, fixture.config)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := client.GetTarget(ctx, environmentID)
			result <- err
		}()
		select {
		case <-fixture.requests:
		case <-time.After(5 * time.Second):
			t.Fatal("the RPC was not dispatched")
		}
		cancel()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("caller cancellation was lost: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the RPC did not return on cancellation")
		}
	})
	t.Run("configured deadline reaches credential source", func(t *testing.T) {
		fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
		fixture.config.Timeout = 500 * time.Millisecond
		token := testJWT(t, testClaims(audience), "late")
		var issued atomic.Int32
		fixture.config.Credential = func(ctx context.Context) (string, error) {
			issued.Add(1)
			<-ctx.Done()
			return token, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		response, err := open(t, fixture.config).GetTarget(ctx, environmentID)
		if response != nil || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || issued.Load() != 1 || len(fixture.requests) != 0 {
			t.Fatalf("the configured deadline did not cover credential retrieval: %v", err)
		}
	})
}

func TestOpenRejectsUnboundConfiguration(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	for _, test := range []struct {
		name   string
		change func(*controllertarget.Config)
	}{
		{"plaintext", func(cfg *controllertarget.Config) { cfg.Origin = "http://127.0.0.1:443" }},
		{"user credentials in origin", func(cfg *controllertarget.Config) { cfg.Origin = "https://user@127.0.0.1:443" }},
		{"extra path", func(cfg *controllertarget.Config) { cfg.Origin += "/another-service" }},
		{"encoded path", func(cfg *controllertarget.Config) { cfg.Origin += "/%2f" }},
		{"empty query", func(cfg *controllertarget.Config) { cfg.Origin += "?" }},
		{"empty fragment", func(cfg *controllertarget.Config) { cfg.Origin += "#" }},
		{"missing URI pin", func(cfg *controllertarget.Config) { cfg.PeerURI = "" }},
		{"missing CA pin", func(cfg *controllertarget.Config) { cfg.RootCAs = nil }},
		{"empty CA pin", func(cfg *controllertarget.Config) { cfg.RootCAs = x509.NewCertPool() }},
		{"missing client certificate", func(cfg *controllertarget.Config) { cfg.ClientCertificate = tls.Certificate{} }},
		{"missing controller id", func(cfg *controllertarget.Config) { cfg.ControllerID = "" }},
		{"missing account id", func(cfg *controllertarget.Config) { cfg.AccountID = "" }},
		{"missing private audience", func(cfg *controllertarget.Config) { cfg.PrivateAudience = "" }},
		{"missing credential source", func(cfg *controllertarget.Config) { cfg.Credential = nil }},
		{"unbounded timeout", func(cfg *controllertarget.Config) { cfg.Timeout = 0 }},
		{"excessive timeout", func(cfg *controllertarget.Config) { cfg.Timeout = time.Minute }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := fixture.config
			test.change(&config)
			client, err := controllertarget.Open(config)
			if err == nil || client != nil {
				t.Fatal("invalid controller transport configuration was accepted")
			}
		})
	}
}

type requestRecord struct {
	method        string
	request       proto.Message
	auth          []string
	clientURI     string
	otherMetadata bool
}

type testReply struct {
	target   *ioriv1.ControllerTarget
	list     *ioriv1.ListTargetsResponse
	projects *ioriv1.ListAssignedProjectsResponse
	err      error
	wait     bool
}

func (f *transportFixture) ListTargets(_ context.Context, _ *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	reply := f.reply.Load()
	return reply.list, reply.err
}

func (f *transportFixture) ListAssignedProjects(_ context.Context, _ *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
	reply := f.reply.Load()
	return reply.projects, reply.err
}

type transportFixture struct {
	ioriv1.UnimplementedInternalControllerServiceServer
	config   controllertarget.Config
	requests chan requestRecord
	reply    atomic.Pointer[testReply]
}

func (f *transportFixture) GetTarget(ctx context.Context, _ *ioriv1.GetTargetRequest) (*ioriv1.ControllerTarget, error) {
	reply := f.reply.Load()
	if reply.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return reply.target, reply.err
}

func (f *transportFixture) record(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	message, _ := req.(proto.Message)
	record := requestRecord{
		method: info.FullMethod, request: message, auth: md.Get("authorization"),
		otherMetadata: len(md.Get("idempotency-key")) != 0 || len(md.Get("x-forwarded-for")) != 0,
	}
	if caller, ok := peer.FromContext(ctx); ok {
		if tlsInfo, ok := caller.AuthInfo.(credentials.TLSInfo); ok && len(tlsInfo.State.VerifiedChains) == 1 {
			record.clientURI = tlsInfo.State.VerifiedChains[0][0].URIs[0].String()
		}
	}
	f.requests <- record
	return next(ctx, req)
}

func newTransportFixture(t *testing.T, auth tls.ClientAuthType) *transportFixture {
	t.Helper()
	serverCA := newAuthority(t)
	controllerCA := newAuthority(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	token := testJWT(t, testClaims(audience), "default")
	fixture := &transportFixture{
		requests: make(chan requestRecord, 16),
		config: controllertarget.Config{
			Origin: "https://" + listener.Addr().String(), PeerURI: serverURI, RootCAs: certPool(serverCA.Leaf),
			ControllerID: controllerID, AccountID: accountID, PrivateAudience: audience,
			ClientCertificate: newLeaf(t, controllerCA, controllerURI, x509.ExtKeyUsageClientAuth),
			Credential:        func(context.Context) (string, error) { return token, nil },
			Timeout:           3 * time.Second,
		},
	}
	fixture.reply.Store(&testReply{target: validTarget()})
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, ClientAuth: auth, ClientCAs: certPool(controllerCA.Leaf),
		Certificates: []tls.Certificate{newLeaf(t, serverCA, serverURI, x509.ExtKeyUsageServerAuth)},
	})), grpc.UnaryInterceptor(fixture.record))
	ioriv1.RegisterInternalControllerServiceServer(server, fixture)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return fixture
}

func open(t *testing.T, cfg controllertarget.Config) *controllertarget.Client {
	t.Helper()
	client, err := controllertarget.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func validTarget() *ioriv1.ControllerTarget {
	return &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{
			Address: &ioriv1.EnvironmentAddress{EnvironmentId: environmentID}, Generation: 4, Mode: "active",
		},
	}
}

func testClaims(aud any) map[string]any {
	return map[string]any{
		"sub": controllerID, "kaname_principal_id": controllerID, "kaname_principal_type": "service_account",
		"kaname_account_id": accountID, "kaname_active_account": accountID, "aud": aud,
	}
}

func mustMarshalString(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func testJWT(t *testing.T, claims map[string]any, signature string) string {
	t.Helper()
	return compactJWT(mustMarshalString(t, claims), signature)
}

func compactJWT(payload, signature string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"test"}`)) + "." + encode([]byte(payload)) + "." + encode([]byte(signature))
}

func certPool(cert *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func newAuthority(t *testing.T) tls.Certificate {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	return newTestCertificate(t, template, tls.Certificate{})
}

func newLeaf(t *testing.T, parent tls.Certificate, rawURI string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	uri, err := url.Parse(rawURI)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{uri},
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	return newTestCertificate(t, template, parent)
}

func newTestCertificate(t *testing.T, template *x509.Certificate, issuer tls.Certificate) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Leaf == nil {
		issuer = tls.Certificate{Leaf: template, PrivateKey: private}
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, issuer.Leaf, public, issuer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Leaf: leaf, PrivateKey: private, Certificate: [][]byte{raw}}
}
