// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	metrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

const browserTestAPIHost = "iori-api.browser.test"

var browserTestMetricsTarget = metricsgrant.Target{
	AccountID: "acc-00000000000000003", ProjectID: "prj-00000000000000004",
	ApplicationID: routeTestApplication, EnvironmentID: routeTestEnvironment, Version: strings.Repeat("a", 64),
}

func newBrowserTestGateway(t *testing.T, policy *Policy, handler http.Handler) (*Gateway, metricsgrant.Trust, ed25519.PublicKey) {
	t.Helper()
	fixture := newRuntimeFixture(t)
	roots := x509.NewCertPool()
	roots.AddCert(fixture.roots["backend"].cert)
	issue := func(profile gatewayIdentityProfile, serial int64, uri *url.URL) tls.Certificate {
		t.Helper()
		leaf := fixture.leaf(profile, serial)
		if uri != nil {
			leaf.URIs = []*url.URL{uri}
		}
		raw := make(map[string][]byte)
		fixture.issue(raw, "leaf", leaf, "backend", runtimeKey(t))
		pair, err := tls.X509KeyPair(raw["leaf.crt"], raw["leaf.key"])
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	apiURI, err := url.Parse(metricsgrant.APIIdentity)
	if err != nil {
		t.Fatal(err)
	}
	apiPair := issue(gatewayIdentityProfile{usage: x509.ExtKeyUsageServerAuth, san: browserTestAPIHost}, 10, apiURI)
	gatewayPair := issue(gatewayIdentityProfile{usage: x509.ExtKeyUsageClientAuth, san: metricsgrant.GatewayCaller}, 11, nil)
	serverTLS, err := metricsgrant.ServerTLS(metricsgrant.GatewayCaller, func() (tls.Certificate, *x509.CertPool, error) {
		_, err := apiPair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: browserTestAPIHost})
		return apiPair, roots, err
	})
	if err != nil {
		t.Fatal(err)
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := metricsgrant.Trust{
		InstallationID: "browser-installation", ClusterID: "browser-cluster", Origin: "https://" + routeTestHosts.Primary,
	}
	api := Upstream{Origin: "https://" + browserTestAPIHost, TLS: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots,
		Certificates: []tls.Certificate{gatewayPair},
	}}
	g, err := NewWithMetricsProof(routeTestHosts, map[Backend]Upstream{Iori: api, Login: api, Issuer: api, Catalog: api}, policy,
		MetricsAdmission{
			Trust: trust,
			Target: func(_ context.Context, env string, _ metrics.Query) (metricsgrant.Target, time.Time, error) {
				target := browserTestMetricsTarget
				if target.EnvironmentID != env {
					return metricsgrant.Target{}, time.Time{}, ErrNotFound
				}
				return target, fixture.now.Add(time.Hour), nil
			},
			SigningKey: func() (ed25519.PrivateKey, error) { return private, nil },
		})
	if err != nil {
		t.Fatal(err)
	}

	listenerContext, closeListener := context.WithCancel(context.Background())
	listener := &browserTestPipeListener{connections: make(chan net.Conn), ctx: listenerContext, close: closeListener}
	server := &http.Server{
		ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		BaseContext: func(net.Listener) context.Context { return t.Context() },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !metricsgrant.ClientPeer(r.TLS, metricsgrant.GatewayCaller, time.Now()) {
				t.Error("Iori API received a request without an authenticated Gateway peer")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			handler.ServeHTTP(w, r)
		}),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(listener, serverTLS)) }()
	t.Cleanup(func() {
		g.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			t.Errorf("shut down Iori API fixture: %v", err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("serve Iori API fixture: %v", err)
			}
		case <-ctx.Done():
			t.Error("Iori API fixture did not stop")
		}
	})
	for backend, upstream := range g.upstreams {
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			if backend != Iori || network != "tcp" || address != browserTestAPIHost+":443" {
				return nil, errors.New("unexpected browser fixture upstream")
			}
			return listener.dial(ctx)
		}
		upstream.transport.reads.DialContext = dial
		upstream.transport.writes.DialContext = dial
	}
	return g, trust, public
}

type browserTestPipeListener struct {
	connections chan net.Conn
	ctx         context.Context
	close       context.CancelFunc
}

func (l *browserTestPipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connections:
		return conn, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *browserTestPipeListener) Close() error {
	l.close()
	return nil
}

func (*browserTestPipeListener) Addr() net.Addr { return browserTestPipeAddr{} }

type browserTestPipeAddr struct{}

func (browserTestPipeAddr) Network() string { return "pipe" }
func (browserTestPipeAddr) String() string  { return browserTestAPIHost }

func (l *browserTestPipeListener) dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	// During shutdown, unblock TLS alerts being written on both ends of the synchronous pipe.
	stop := context.AfterFunc(l.ctx, func() { _ = client.Close() })
	var err error
	select {
	case l.connections <- server:
		return &browserTestPipeConn{Conn: client, stop: stop}, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-l.ctx.Done():
		err = net.ErrClosed
	}
	stop()
	_ = client.Close()
	_ = server.Close()
	return nil, err
}

type browserTestPipeConn struct {
	net.Conn
	stop func() bool
}

func (c *browserTestPipeConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func TestBrowserGatewayRelaysVerifiedMetricsOverMutualTLS(t *testing.T) {
	const bearer = "Bearer browser-metrics"
	auth := policyUser()
	auth.actor.SubjectID = "user:usr-00000000000000005"
	auth.actor.ClientID = "portal"
	auth.actor.AccountID = "acc-00000000000000006"
	auth.actor.DirectAudience = "https://" + routeTestHosts.Primary
	auth.allow, auth.allowObject = metricsgrant.Action, "iori_environment:"+routeTestEnvironment
	actor := auth.actor
	end := time.Now().Unix() - 60
	query := metrics.Query{Metric: metrics.RequestRate, Start: end - 300, End: end, Step: 30}
	target := metricsPath + "?" + metricsQueryString(query)

	var trust metricsgrant.Trust
	var public ed25519.PublicKey
	g, trust, public := newBrowserTestGateway(t, NewPolicy(auth, nil), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != target || r.Header.Get("Authorization") != bearer {
			t.Error("Iori API did not receive the authorized request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, ok := metricsgrant.Relay(r.Context(), r, actor, query)
		raw, relayed, forwarded := metricsgrant.Forward(ctx, trust, query, time.Now())
		verified, valid := metricsgrant.Verify(raw, trust, public, time.Now())
		if !ok || !forwarded || !valid || verified != relayed || verified.Target != browserTestMetricsTarget ||
			verified.ActorAccount != actor.AccountID || verified.Subject != actor.SubjectID {
			t.Error("Iori API did not relay the signed proof for the authorized actor and target")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set(metricsgrant.Header, raw)
		w.WriteHeader(http.StatusNoContent)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	request := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, target, nil).WithContext(ctx)
	request.Header.Set("Authorization", bearer)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, request)
	if w.Code != http.StatusNoContent || w.Header().Get(metricsgrant.Header) != "" {
		t.Fatalf("unexpected Gateway response status %d: %s", w.Code, w.Body.String())
	}
}
