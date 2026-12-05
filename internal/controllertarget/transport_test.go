// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	environmentID = "ien-0123456789abcdefg"
	serverURI     = "spiffe://iori.test/private-controller-api"
	controllerURI = "spiffe://controller.test/executor"
	firstToken    = "synthetic.controller.first"
	secondToken   = "synthetic.controller.second"
)

func TestGetTargetUsesOnlyTheRotatingControllerCredential(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	var issued atomic.Int32
	fixture.config.Credential = func(context.Context) (string, error) {
		if issued.Add(1) == 1 {
			return firstToken, nil
		}
		return secondToken, nil
	}
	client := open(t, fixture.config)

	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
		"authorization", "Bearer synthetic.user", "idempotency-key", "synthetic-key", "x-forwarded-for", "127.0.0.2",
	))
	for _, token := range []string{firstToken, secondToken} {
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
			var issued atomic.Int32
			fixture.config.Credential = func(context.Context) (string, error) {
				issued.Add(1)
				return firstToken, nil
			}
			response, err := open(t, fixture.config).GetTarget(t.Context(), environmentID)
			if response != nil || status.Code(err) != codes.Unavailable || issued.Load() != 0 || len(fixture.requests) != 0 {
				t.Fatalf("failed TLS boundary allowed a credential read or authority result: %v", err)
			}
		})
	}
}

func TestGetTargetRejectsCredentialErrorsWithoutLeakingTokens(t *testing.T) {
	for _, test := range []struct {
		name  string
		token string
		err   error
		code  codes.Code
	}{
		{name: "source failed with previous token", token: firstToken, err: errors.New(firstToken), code: codes.Unavailable},
		{name: "empty", code: codes.Unauthenticated},
		{name: "embedded authorization", token: "Bearer " + firstToken, code: codes.Unauthenticated},
		{name: "header control", token: firstToken + "\r\n", code: codes.Unauthenticated},
		{name: "overlong", token: firstToken + strings.Repeat("A", 16<<10), code: codes.Unauthenticated},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
			fixture.config.Credential = func(context.Context) (string, error) { return test.token, test.err }
			client := open(t, fixture.config)
			response, err := client.GetTarget(t.Context(), environmentID)
			if response != nil || status.Code(err) != test.code || strings.Contains(err.Error(), firstToken) || len(fixture.requests) != 0 {
				t.Fatal("credential failure was not contained by the transport")
			}
		})
	}
}

func TestGetTargetRejectsBadScopeAndRedactsPeerErrors(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	client := open(t, fixture.config)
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
	fixture.reply.Store(&testReply{err: status.Error(codes.PermissionDenied, firstToken)})
	response, err = client.GetTarget(t.Context(), environmentID)
	if response != nil || status.Code(err) != codes.PermissionDenied || strings.Contains(err.Error(), firstToken) {
		t.Fatal("peer error lost its code or disclosed raw text")
	}
	fixture.reply.Store(&testReply{err: status.Error(codes.Unavailable, firstToken)})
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
		var issued atomic.Int32
		fixture.config.Credential = func(ctx context.Context) (string, error) {
			issued.Add(1)
			<-ctx.Done()
			return firstToken, ctx.Err()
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
		{"missing credential source", func(cfg *controllertarget.Config) { cfg.Credential = nil }},
		{"unbounded timeout", func(cfg *controllertarget.Config) { cfg.Timeout = 0 }},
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
	request       any
	auth          []string
	clientURI     string
	otherMetadata bool
}

type testReply struct {
	target *ioriv1.ControllerTarget
	err    error
	wait   bool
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
	record := requestRecord{
		method: info.FullMethod, request: req, auth: md.Get("authorization"),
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
	fixture := &transportFixture{
		requests: make(chan requestRecord, 16),
		config: controllertarget.Config{
			Origin: "https://" + listener.Addr().String(), PeerURI: serverURI, RootCAs: certPool(serverCA.Leaf),
			ClientCertificate: newLeaf(t, controllerCA, controllerURI, x509.ExtKeyUsageClientAuth),
			Credential:        func(context.Context) (string, error) { return firstToken, nil },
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
		template.IPAddresses = []net.IP{netip.MustParseAddr("127.0.0.1").AsSlice()}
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
