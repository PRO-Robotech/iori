// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/service"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestSurfacesDrainAcceptedRequest(t *testing.T) {
	var databaseDown, mutationsDown, slowFlush atomic.Bool
	check := func(down *atomic.Bool) func(context.Context) error {
		return func(context.Context) error {
			if down.Load() {
				return errors.New("credentials used by the probe")
			}
			return nil
		}
	}
	authority := &drainAuthority{entered: make(chan struct{}), release: make(chan struct{})}
	checkMutation := check(&mutationsDown)
	checkFlush := func(ctx context.Context) error {
		if slowFlush.Load() {
			<-ctx.Done()
			return ctx.Err()
		}
		return checkMutation(ctx)
	}
	s, listeners, public, privateTLS := testServer(t, authority, check(&databaseDown), checkFlush)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, listeners[:]) }()
	publicURL := "https://" + listeners[0].Addr().String()
	opsURL := "http://" + listeners[2].Addr().String()
	ops := &http.Client{Timeout: 2 * time.Second}
	waitReadinessCode(t, ops, opsURL, http.StatusOK)

	for _, path := range []string{"/livez", "/readyz", "/metrics", ioriv1.InternalControllerService_ListTargets_FullMethodName} {
		if code, _ := get(t, public, publicURL+path); code != http.StatusNotFound {
			t.Fatalf("public %s status = %d", path, code)
		}
	}
	if code, _ := get(t, ops, opsURL+"/operations/id"); code != http.StatusNotFound {
		t.Fatalf("operations listener exposed API: %d", code)
	}
	if code, body := get(t, ops, opsURL+"/metrics"); code != http.StatusOK || body != "iori_test 1\n" {
		t.Fatalf("operations metrics = %d %s", code, body)
	}

	mutationsDown.Store(true)
	requireReadiness(t, ops, opsURL, http.StatusOK, readinessResponse{Status: "ready"})
	mutationsDown.Store(false)
	slowFlush.Store(true)
	requireReadiness(t, ops, opsURL, http.StatusOK, readinessResponse{Status: "ready"})
	slowFlush.Store(false)
	databaseDown.Store(true)
	requireReadiness(t, ops, opsURL, http.StatusServiceUnavailable, readinessResponse{Status: "not_ready"})
	if code, _ := get(t, ops, opsURL+"/livez"); code != http.StatusOK {
		t.Fatalf("database failure changed liveness: %d", code)
	}
	databaseDown.Store(false)

	noClientCert := privateTLS.Clone()
	noClientCert.Certificates = nil
	requirePrivateCode(t, listeners[1].Addr().String(), noClientCert, codes.Unavailable)
	requirePrivateCode(t, listeners[1].Addr().String(), privateTLS, codes.OK)

	response := make(chan struct {
		code int
		err  error
	}, 1)
	go func() {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, publicURL+"/operations/id", nil)
		if err == nil {
			request.Header.Set("Authorization", "Bearer fixture")
			// The caller stays connected when the server receives its stop signal.
			resp, requestErr := public.Do(request.WithContext(context.WithoutCancel(ctx)))
			if requestErr == nil {
				_ = resp.Body.Close()
				response <- struct {
					code int
					err  error
				}{resp.StatusCode, nil}
				return
			}
			err = requestErr
		}
		response <- struct {
			code int
			err  error
		}{err: err}
	}()
	t.Cleanup(func() {
		select {
		case <-authority.release:
		default:
			close(authority.release)
		}
	})
	select {
	case <-authority.entered:
	case <-time.After(time.Second):
		t.Fatal("request did not reach public admission")
	}
	cancel()
	waitReadinessCode(t, ops, opsURL, http.StatusServiceUnavailable)
	requireReadiness(t, ops, opsURL, http.StatusServiceUnavailable, readinessResponse{Status: "shutting_down"})
	close(authority.release)
	reply := <-response
	if reply.err != nil || reply.code != http.StatusUnauthorized {
		t.Fatalf("accepted request did not drain: %+v", reply)
	}
	if err := <-done; err != nil {
		t.Fatalf("graceful shutdown: %v", err)
	}
}

func TestListenerFailureClosesOtherSurfaces(t *testing.T) {
	s, listeners, _, _ := testServer(t, &drainAuthority{}, healthy, healthy)
	done := make(chan error, 1)
	go func() { done <- s.serve(t.Context(), listeners[:]) }()
	waitReadinessCode(t, &http.Client{Timeout: time.Second}, "http://"+listeners[2].Addr().String(), http.StatusOK)
	if err := listeners[2].Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || err.Error() != "operations HTTP listener stopped unexpectedly" {
			t.Fatalf("unexpected listener failure result: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not observe lost operations listener")
	}
	for _, listener := range listeners[:2] {
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("listener %s remained open", listener.Addr())
		}
	}
}

func TestMaintenanceListenerJoinsPrivateTLSAndShutdown(t *testing.T) {
	server, listeners, _, clientTLS := testServer(t, &drainAuthority{}, healthy, healthy)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	maintenance := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	maintenance.Addr = listener.Addr().String()
	maintenance.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{server.config.PrivateCertificate}, ClientCAs: server.config.ControllerRoots,
		MinVersion: tls.VersionTLS12,
	}
	server.config.Maintenance = maintenance
	if err := validateConfig(server.config); err == nil {
		t.Fatal("maintenance listener admitted without client verification")
	}
	maintenance.TLSConfig.ClientAuth = tls.RequireAndVerifyClientCert
	if err := validateConfig(server.config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.serve(ctx, append(listeners[:], listener)) }()
	transport := &http.Transport{TLSClientConfig: clientTLS}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	address := "https://" + maintenance.Addr
	if code, _ := get(t, client, address); code != http.StatusNoContent {
		t.Fatalf("maintenance listener returned %d", code)
	}
	anonymous := clientTLS.Clone()
	anonymous.Certificates = nil
	rejected := &http.Client{Transport: &http.Transport{TLSClientConfig: anonymous}, Timeout: time.Second}
	defer rejected.CloseIdleConnections()
	if response, err := rejected.Get(address); err == nil {
		_ = response.Body.Close()
		t.Fatal("maintenance listener accepted a connection without a certificate")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shut down maintenance listener: %v", err)
	}
	if response, err := client.Get(address); err == nil {
		_ = response.Body.Close()
		t.Fatal("maintenance listener remained open after shutdown")
	}
}

func TestVaultProjectionListenerReloadsCertificateWithVerifiedMTLS(t *testing.T) {
	server, listeners, _, clientTLS := testServer(t, &drainAuthority{}, healthy, healthy)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	projection := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	projection.Addr = listener.Addr().String()
	var unavailable atomic.Bool
	reload := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if unavailable.Load() {
			return nil, errors.New("projected certificate unavailable")
		}
		return &server.config.PrivateCertificate, nil
	}
	trust := &tls.Config{
		GetCertificate: reload, ClientCAs: server.config.ControllerRoots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
	}
	server.config.VaultProjectionAuthority = projection
	clientCert := clientTLS.Certificates[0]
	for _, tc := range []struct {
		name   string
		change func(*tls.Config)
	}{
		{"missing callback", func(c *tls.Config) { c.GetCertificate = nil }},
		{"static fallback masks rotation", func(c *tls.Config) {
			c.Certificates = []tls.Certificate{server.config.PrivateCertificate}
		}},
		{"missing projected pair", func(c *tls.Config) {
			c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
		}},
		{"client-only pair", func(c *tls.Config) {
			c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &clientCert, nil }
		}},
		{"mismatched server key", func(c *tls.Config) {
			pair := server.config.PrivateCertificate
			pair.PrivateKey = clientCert.PrivateKey
			c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }
		}},
		{"client verification optional", func(c *tls.Config) { c.ClientAuth = tls.VerifyClientCertIfGiven }},
		{"empty client roots", func(c *tls.Config) { c.ClientCAs = x509.NewCertPool() }},
		{"old TLS", func(c *tls.Config) { c.MinVersion = tls.VersionTLS12 }},
		{"session resumption", func(c *tls.Config) { c.SessionTicketsDisabled = false }},
		{"connection config override", func(c *tls.Config) {
			c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			projection.TLSConfig = trust.Clone()
			tc.change(projection.TLSConfig)
			if err := validateConfig(server.config); err == nil {
				t.Fatal("accepted invalid Vault projection TLS")
			}
		})
	}
	projection.TLSConfig = trust
	t.Run("image import still requires its initial pair", func(t *testing.T) {
		both := server.config
		owner := newHTTPServer(http.NotFoundHandler())
		owner.Addr = "127.0.0.1:18443"
		owner.TLSConfig = trust.Clone()
		both.ImageImportAuthority = owner
		if validateConfig(both) == nil {
			t.Fatal("accepted callback-only image import identity")
		}
		owner.TLSConfig.Certificates = []tls.Certificate{server.config.PrivateCertificate}
		if err := validateConfig(both); err != nil {
			t.Fatal(err)
		}
	})
	admission := apigrpc.ClosedControllerAdmission{}
	host, err := New(server.config, Dependencies{
		Service: &service.Service{}, PublicAuthority: &drainAuthority{}, PrivateAuthority: admission, ControllerVerifier: admission,
		EmptyControllerCatalog: true, CheckReadiness: func(context.Context) (error, error) { return nil, nil }, Metrics: http.NotFoundHandler(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- host.serve(ctx, append(listeners[:], listener)) }()
	address := "https://" + projection.Addr
	request := func(config *tls.Config, wantOK bool) {
		t.Helper()
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}, Timeout: time.Second}
		response, err := client.Get(address)
		if err != nil {
			if wantOK {
				t.Fatal(err)
			}
			return
		}
		defer response.Body.Close()
		if !wantOK || response.StatusCode != http.StatusNoContent {
			t.Fatalf("unexpected Vault projection response %d (want success: %t)", response.StatusCode, wantOK)
		}
	}
	request(clientTLS, true)
	anonymous := clientTLS.Clone()
	anonymous.Certificates = nil
	request(anonymous, false)
	wrongClient := testCert(t, x509.ExtKeyUsageClientAuth)
	untrusted := clientTLS.Clone()
	untrusted.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &wrongClient, nil }
	request(untrusted, false)
	unavailable.Store(true)
	request(clientTLS, false)
	unavailable.Store(false)
	request(clientTLS, true)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPrivateHandshakeCannotHoldShutdown(t *testing.T) {
	s, listeners, _, privateTLS := testServer(t, &drainAuthority{}, healthy, healthy)
	s.config.ShutdownTimeout = time.Second
	handshake := make(chan struct{}, 2)
	listeners[1] = handshakeListener{listeners[1], handshake}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, listeners[:]) }()
	ops, opsURL := &http.Client{Timeout: time.Second}, "http://"+listeners[2].Addr().String()
	waitReadinessCode(t, ops, opsURL, http.StatusOK)

	privateAddress := listeners[1].Addr().String()
	controllerConn, err := grpc.NewClient(privateAddress, grpc.WithTransportCredentials(credentials.NewTLS(privateTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer controllerConn.Close()
	controller := ioriv1.NewInternalControllerServiceClient(controllerConn)
	report := func() (*operation.Operation, error) {
		callCtx, release := context.WithTimeout(t.Context(), time.Second)
		defer release()
		callCtx = metadata.AppendToOutgoingContext(callCtx, "authorization", "Bearer fixture")
		return controller.ReportStatus(callCtx, &ioriv1.ReportStatusRequest{})
	}
	if response, err := report(); err != nil || response.GetId() != fixtureReportID || !response.GetDone() {
		t.Fatalf("established transport did not reach test handler: %v, %v", response, err)
	}
	select {
	case <-handshake:
	default:
		t.Fatal("control RPC did not establish the first handshake")
	}

	conn, err := net.DialTimeout("tcp", privateAddress, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-handshake:
	case <-time.After(time.Second):
		t.Fatal("private handshake did not start")
	}
	cancel()
	waitReadinessCode(t, ops, opsURL, http.StatusServiceUnavailable)
	_, err = report()
	rejected := status.Convert(err)
	details := rejected.Details()
	if rejected.Code() != codes.Unavailable || len(details) != 1 {
		t.Fatalf("draining private API did not return a canonical refusal: %v", rejected)
	}
	info, ok := details[0].(*errdetails.ErrorInfo)
	if !ok || info.Domain != apierror.Domain || info.Reason != "DEPENDENCY_UNAVAILABLE" ||
		info.Metadata["nextAction"] != "retry_same_request" || info.Metadata["retryable"] != "true" {
		t.Fatalf("draining private API returned unexpected error details: %v", details)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrShutdownTimeout) {
			t.Fatalf("shutdown result = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("private handshake held shutdown past its deadline")
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("private handshake socket remained open: %v", err)
	}
}

type drainAuthority struct {
	entered, release chan struct{}
}

func (a *drainAuthority) Authenticate(ctx context.Context, _ string) (access.Actor, error) {
	close(a.entered)
	select {
	case <-a.release:
		return access.Actor{}, access.ErrUnauthenticated
	case <-ctx.Done():
		return access.Actor{}, ctx.Err()
	}
}

func (*drainAuthority) Check(context.Context, access.Actor, string, string) (bool, error) {
	return false, access.ErrUnavailable
}

type verifiedController struct{}

func (verifiedController) VerifyController(context.Context, *x509.Certificate, string) (access.Actor, error) {
	return access.Actor{SubjectID: "service_account:controller", ClientID: "client", ExpiresAt: time.Now().Add(time.Minute)}, nil
}

const (
	fixtureTargetPage = "fixture-target-page"
	fixtureReportID   = "fixture-report-status"
)

type shutdownController struct {
	ioriv1.UnimplementedInternalControllerServiceServer
}

func (shutdownController) ListTargets(context.Context, *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	page := fixtureTargetPage
	return &ioriv1.ListTargetsResponse{NextPageToken: &page}, nil
}

func (shutdownController) ReportStatus(context.Context, *ioriv1.ReportStatusRequest) (*operation.Operation, error) {
	return &operation.Operation{Id: fixtureReportID, Done: true}, nil
}

type handshakeListener struct {
	net.Listener
	started chan struct{}
}

func (l handshakeListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &handshakeConn{Conn: conn, started: l.started}, nil
}

type handshakeConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *handshakeConn) SetDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		c.once.Do(func() { c.started <- struct{}{} })
	}
	return c.Conn.SetDeadline(deadline)
}

func (c *handshakeConn) SetReadDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		c.once.Do(func() { c.started <- struct{}{} })
	}
	return c.Conn.SetReadDeadline(deadline)
}

func healthy(context.Context) error { return nil }

func testServer(t *testing.T, authority access.Authority, database, mutation func(context.Context) error) (*Server, [3]net.Listener, *http.Client, *tls.Config) {
	t.Helper()
	var listeners [3]net.Listener
	for i := range listeners {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = listener
		t.Cleanup(func() { _ = listener.Close() })
	}
	publicCert := testCert(t, x509.ExtKeyUsageServerAuth)
	privateCert := testCert(t, x509.ExtKeyUsageServerAuth)
	clientCert := testCert(t, x509.ExtKeyUsageClientAuth)
	roots := func(cert tls.Certificate) *x509.CertPool {
		result := x509.NewCertPool()
		result.AddCert(cert.Leaf)
		return result
	}
	probes := newProbes(func(ctx context.Context) (error, error) {
		if err := database(ctx); err != nil {
			return err, nil
		}
		return nil, mutation(ctx)
	}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "iori_test 1\n")
	}))
	public, err := apihttp.NewWithAdmission(&service.Service{}, authority, false, probes.accepting.Load)
	if err != nil {
		t.Fatal(err)
	}
	private, err := apigrpc.NewWithAdmission(privateCert, roots(clientCert), verifiedController{}, shutdownController{}, &operation.UnimplementedOperationServiceServer{}, probes.accepting.Load)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		PublicAddress: listeners[0].Addr().String(), PrivateAddress: listeners[1].Addr().String(), OpsAddress: listeners[2].Addr().String(),
		PublicCertificate: publicCert, PrivateCertificate: privateCert, ControllerRoots: roots(clientCert), ShutdownTimeout: 3 * time.Second,
	}
	server := &Server{config: cfg, public: newHTTPServer(public), private: private, ops: newHTTPServer(probes), probes: probes}
	server.public.TLSConfig = &tls.Config{Certificates: []tls.Certificate{publicCert}}
	publicClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots(publicCert)}},
		Timeout:   4 * time.Second,
	}
	t.Cleanup(publicClient.CloseIdleConnections)
	return server, listeners, publicClient, &tls.Config{RootCAs: roots(privateCert), Certificates: []tls.Certificate{clientCert}}
}

func testCert(t *testing.T, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}
}

func requirePrivateCode(t *testing.T, address string, tlsConfig *tls.Config, code codes.Code) {
	t.Helper()
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer fixture")
	response, err := ioriv1.NewInternalControllerServiceClient(conn).ListTargets(ctx, &ioriv1.ListTargetsRequest{})
	if status.Code(err) != code {
		t.Fatalf("private response = %v, want %s", err, code)
	}
	if code == codes.OK && response.GetNextPageToken() != fixtureTargetPage {
		t.Fatalf("established transport did not reach ListTargets test handler: %v", response)
	}
}

func waitReadinessCode(t *testing.T, client *http.Client, address string, code int) {
	t.Helper()
	deadline := time.After(time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		res, err := client.Get(address + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == code {
				return
			}
		}
		select {
		case <-deadline:
			t.Fatalf("operations listener did not return %d", code)
		case <-tick.C:
		}
	}
}

func get(t *testing.T, client *http.Client, url string) (int, string) {
	t.Helper()
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

func requireReadiness(t *testing.T, client *http.Client, address string, code int, want readinessResponse) {
	t.Helper()
	gotCode, body := get(t, client, address+"/readyz")
	var got readinessResponse
	if gotCode != code || json.Unmarshal([]byte(body), &got) != nil || got != want {
		t.Fatalf("readiness status = %d %s, want %d %+v", gotCode, body, code, want)
	}
}
