// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

const transportTestPeer = "spiffe://fixture.iori/owners/routes"

type transportTestCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pool *x509.CertPool
}

func newTransportTestCA(t *testing.T) transportTestCA {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: "readback test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return transportTestCA{cert: cert, key: privateKey, pool: pool}
}

func (ca transportTestCA) issue(t *testing.T, usage x509.ExtKeyUsage, ip string, rawURIs ...string) tls.Certificate {
	t.Helper()
	var uris []*url.URL
	for _, raw := range rawURIs {
		// Keep the exact SAN bytes, including a trailing empty fragment when present.
		uris = append(uris, &url.URL{Scheme: "spiffe", Opaque: raw[len("spiffe:"):]})
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: "readback test peer"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: uris,
	}
	if ip != "" {
		template.IPAddresses = []net.IP{net.ParseIP(ip)}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, publicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: privateKey}
}

func startTransportTestOwner(t *testing.T, cfg *tls.Config, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = cfg
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}

func TestOwnerTransportAuthenticatesExactPeerBeforeRequest(t *testing.T) {
	ca := newTransportTestCA(t)
	foreign := newTransportTestCA(t)
	cert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://fixture.iori/iori/readback")
	tests := []struct {
		name       string
		issuer     transportTestCA
		ip         string
		uris       []string
		clientAuth tls.ClientAuthType
		accepted   bool
	}{
		{"matching", ca, "127.0.0.1", []string{transportTestPeer}, tls.RequireAndVerifyClientCert, true},
		{"same CA different owner", ca, "127.0.0.1", []string{"spiffe://fixture.iori/owners/jobs"}, tls.RequireAndVerifyClientCert, false},
		{"same CA similar owner", ca, "127.0.0.1", []string{transportTestPeer + "-replica"}, tls.RequireAndVerifyClientCert, false},
		{"same CA ambiguous owner", ca, "127.0.0.1", []string{transportTestPeer, "spiffe://fixture.iori/owners/jobs"}, tls.RequireAndVerifyClientCert, false},
		{"same CA noncanonical owner", ca, "127.0.0.1", []string{transportTestPeer + "#"}, tls.RequireAndVerifyClientCert, false},
		{"wrong hostname", ca, "127.0.0.2", []string{transportTestPeer}, tls.RequireAndVerifyClientCert, false},
		{"untrusted CA", foreign, "127.0.0.1", []string{transportTestPeer}, tls.RequireAndVerifyClientCert, false},
		{"one-way TLS", ca, "127.0.0.1", []string{transportTestPeer}, tls.NoClientCert, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var authenticated, requests atomic.Int32
			endpoint := startTransportTestOwner(t, &tls.Config{
				Certificates: []tls.Certificate{test.issuer.issue(t, x509.ExtKeyUsageServerAuth, test.ip, test.uris...)},
				ClientCAs:    ca.pool, ClientAuth: test.clientAuth,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.VerifiedChains) > 0 {
						authenticated.Add(1)
					}
					return nil
				},
			}, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/readback" ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
					t.Errorf("unexpected HTTP request: %s %s", r.Method, r.URL)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != `{"requestId":"case"}` {
					t.Errorf("read request %q: %v", body, err)
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				io.WriteString(w, `{"result":"confirmed"}`)
			})
			owner, err := newOwnerConnection(OwnerConfig{ID: "routes", Origin: endpoint, PeerURI: transportTestPeer, ClientCertificate: cert, RootCAs: ca.pool}, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			body, err := owner.read(t.Context(), []byte(`{"requestId":"case"}`))
			if test.accepted {
				if err != nil || string(body) != `{"result":"confirmed"}` || authenticated.Load() != 1 || requests.Load() != 1 {
					t.Fatalf("read result %q, error %v, authentications %d, requests %d", body, err, authenticated.Load(), requests.Load())
				}
			} else if !errors.Is(err, errOwnerUnavailable) || body != nil || authenticated.Load() != 0 || requests.Load() != 0 {
				t.Fatalf("rejected peer result %q, error %v, authentications %d, requests %d", body, err, authenticated.Load(), requests.Load())
			}
		})
	}
}

func TestOwnerTransportBoundsResponseAndFollowsNoRedirect(t *testing.T) {
	ca := newTransportTestCA(t)
	cert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://fixture.iori/iori/readback")
	serverCert := ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", transportTestPeer)
	boundary := bytes.Repeat([]byte(" "), 4<<20)
	copy(boundary, `{}`)
	tests := []struct {
		name            string
		body            []byte
		contentType     string
		contentEncoding string
		status          int
		stream          bool
		want            error
	}{
		{name: "exact limit", contentType: "application/json", body: boundary},
		{name: "declared excess", contentType: "application/json", body: append(bytes.Clone(boundary), ' '), want: errOwnerResponseLimit},
		{name: "streaming excess", contentType: "application/json", body: append(bytes.Clone(boundary), ' '), stream: true, want: errOwnerResponseLimit},
		{name: "non-JSON", contentType: "text/html", body: []byte("<p>private</p>"), want: errOwnerUnavailable},
		{name: "non-UTF8 charset", contentType: "application/json; charset=latin-1", body: []byte(`{}`), want: errOwnerUnavailable},
		{name: "not UTF8", contentType: "application/json", body: []byte{0xff}, want: errOwnerUnavailable},
		{name: "content encoding", contentType: "application/json", contentEncoding: "gzip", body: []byte(`{}`), want: errOwnerUnavailable},
		{name: "redirect", status: http.StatusTemporaryRedirect, want: errOwnerUnavailable},
		{name: "bounded owner packet refused", status: http.StatusRequestEntityTooLarge, want: errOwnerResponseLimit},
		{name: "unexpected success status", status: http.StatusCreated, contentType: "application/json", body: []byte(`{}`), want: errOwnerUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			endpoint := startTransportTestOwner(t, &tls.Config{
				Certificates: []tls.Certificate{serverCert}, ClientCAs: ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
			}, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path != "/v1/readback" {
					t.Errorf("request to unexpected path %q", r.URL.Path)
					return
				}
				w.Header().Set("Content-Type", test.contentType)
				if test.contentEncoding != "" {
					w.Header().Set("Content-Encoding", test.contentEncoding)
				}
				if test.status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/other")
				}
				if !test.stream {
					w.Header().Set("Content-Length", strconv.Itoa(len(test.body)))
				}
				status := test.status
				if status == 0 {
					status = http.StatusOK
				}
				w.WriteHeader(status)
				if test.stream {
					w.(http.Flusher).Flush()
				}
				_, _ = w.Write(test.body)
			})
			owner, err := newOwnerConnection(OwnerConfig{ID: "routes", Origin: endpoint, PeerURI: transportTestPeer, ClientCertificate: cert, RootCAs: ca.pool}, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := owner.read(t.Context(), make([]byte, (4<<20)+1)); !errors.Is(err, errOwnerUnavailable) || requests.Load() != 0 {
				t.Fatalf("excess request error %v, requests %d", err, requests.Load())
			}
			body, err := owner.read(t.Context(), []byte(`{}`))
			if !errors.Is(err, test.want) || test.want != nil && body != nil || test.want == nil && !bytes.Equal(body, test.body) || requests.Load() != 1 {
				t.Fatalf("read result length %d, error %v (want %v), requests %d", len(body), err, test.want, requests.Load())
			}
		})
	}
}

func TestOwnerTransportReadDeadlineIncludesBody(t *testing.T) {
	ca := newTransportTestCA(t)
	cert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://fixture.iori/iori/readback")
	finish := make(chan struct{})
	defer close(finish)
	headersSent := make(chan struct{})
	endpoint := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", transportTestPeer)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.(http.Flusher).Flush()
		close(headersSent)
		<-finish
	})
	owner, err := newOwnerConnection(OwnerConfig{ID: "routes", Origin: endpoint, PeerURI: transportTestPeer, ClientCertificate: cert, RootCAs: ca.pool}, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	body, err := owner.read(ctx, []byte(`{}`))
	if !errors.Is(err, errOwnerUnavailable) || body != nil || ctx.Err() != nil {
		t.Fatalf("stalled body result %q, error %v, parent context %v", body, err, ctx.Err())
	}
	select {
	case <-headersSent:
	default:
		t.Fatal("readback timed out before response headers")
	}
}

func TestOwnerTransportRejectsInvalidConfig(t *testing.T) {
	ca := newTransportTestCA(t)
	valid := OwnerConfig{
		ID: "routes", Origin: "https://owner.fixture.iori", PeerURI: transportTestPeer, RootCAs: ca.pool,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://fixture.iori/iori/readback"),
	}
	tests := []struct {
		name   string
		mutate func(*OwnerConfig)
	}{
		{"HTTP", func(c *OwnerConfig) { c.Origin = "http://owner.fixture.iori" }},
		{"path", func(c *OwnerConfig) { c.Origin += "/attacker" }},
		{"userinfo", func(c *OwnerConfig) { c.Origin = "https://token@owner.fixture.iori" }},
		{"query", func(c *OwnerConfig) { c.Origin += "?token=hidden" }},
		{"fragment", func(c *OwnerConfig) { c.Origin += "#" }},
		{"CA missing", func(c *OwnerConfig) { c.RootCAs = nil }},
		{"client certificate missing", func(c *OwnerConfig) { c.ClientCertificate.Certificate = nil }},
		{"key missing", func(c *OwnerConfig) { c.ClientCertificate.PrivateKey = nil }},
		{"SPIFFE trust domain alone", func(c *OwnerConfig) { c.PeerURI = "spiffe://fixture.iori" }},
		{"SPIFFE alias", func(c *OwnerConfig) { c.PeerURI = "spiffe://fixture.iori/owners/../routes" }},
		{"SPIFFE port", func(c *OwnerConfig) { c.PeerURI = "spiffe://fixture.iori:123/owners/routes" }},
		{"SPIFFE query", func(c *OwnerConfig) { c.PeerURI += "?" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := valid
			test.mutate(&cfg)
			if owner, err := newOwnerConnection(cfg, time.Second); owner != nil || !errors.Is(err, errOwnerConfig) {
				t.Fatalf("invalid config produced error %v", err)
			}
		})
	}
}
