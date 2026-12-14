// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	probeHost     = "edge.example.test"
	probeEndpoint = "https://" + probeHost + "/application/health"
	probeID       = "bcd2057f-418c-41d8-8521-9716cea4925e"
	probeNonce    = "bfd2057f-418c-41d8-8521-9716cea4925e"
)

func TestProbeOnConfiguredHTTPSPath(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	cert, roots := probeCertificate(t, probeHost)
	requests := make(chan *http.Request, 1)
	server := probeServer(t, cert, tls.VersionTLS13, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r
		w.Header().Set(requestIDHeader, probeID)
		w.Header().Set(NonceHeader, r.Header.Get(NonceHeader))
		_, _ = io.WriteString(w, "healthy")
	}))
	client := probeClient(t, roots, server)
	if id, status, err := client.Probe(t.Context(), strings.ToUpper(probeNonce)); id != "" || status != 0 ||
		!errors.Is(err, errNonce) || len(requests) != 0 {
		t.Fatalf("noncanonical nonce reached HTTPS: %q, %d, %v", id, status, err)
	}
	id, status, err := client.Probe(t.Context(), probeNonce)
	if err != nil || id != probeID || status != http.StatusOK {
		t.Fatalf("Probe() = %q, %d, %v", id, status, err)
	}
	r := <-requests
	if r.Method != http.MethodGet || r.Host != probeHost || r.RequestURI != "/application/health" ||
		r.TLS.ServerName != probeHost || r.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("unexpected request %s %s%s through %+v", r.Method, r.Host, r.RequestURI, r.TLS)
	}
	if nonces := r.Header.Values(NonceHeader); len(nonces) != 1 || nonces[0] != probeNonce ||
		r.Header.Get("Cache-Control") != "no-cache, no-store" || r.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("unexpected probe request headers: %v", r.Header)
	}
	for _, header := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Forwarded",
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Accept-Encoding", requestIDHeader} {
		if r.Header.Get(header) != "" {
			t.Errorf("unexpected %s header", header)
		}
	}
}

func TestProbeDoesNotFollowRedirects(t *testing.T) {
	cert, roots := probeCertificate(t, probeHost)
	var calls atomic.Int32
	server := probeServer(t, cert, tls.VersionTLS13, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set(requestIDHeader, probeID)
		w.Header().Set(NonceHeader, r.Header.Get(NonceHeader))
		if r.URL.Path == "/application/health" {
			http.Redirect(w, r, "/alternate", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	id, status, err := probeClient(t, roots, server).Probe(t.Context(), probeNonce)
	if err == nil || id != "" || status != 0 || calls.Load() != 1 {
		t.Fatalf("Probe() = %q, %d, %v with %d requests", id, status, err, calls.Load())
	}
}

func TestProbeRejectsUntrustedPeersBeforeSendingHTTP(t *testing.T) {
	_, unrelatedRoots := probeCertificate(t, probeHost)
	for _, tc := range []struct {
		name      string
		san       string
		tls       uint16
		wrongRoot bool
	}{
		{name: "hostname mismatch", san: "other.example.test", tls: tls.VersionTLS13},
		{name: "wildcard SAN", san: "*.example.test", tls: tls.VersionTLS13},
		{name: "CN only", tls: tls.VersionTLS13},
		{name: "unknown root", san: probeHost, tls: tls.VersionTLS13, wrongRoot: true},
		{name: "TLS 1.2", san: probeHost, tls: tls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, roots := probeCertificate(t, tc.san)
			if tc.wrongRoot {
				roots = unrelatedRoots
			}
			var calls atomic.Int32
			server := probeServer(t, cert, tc.tls, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.Header().Set(requestIDHeader, probeID)
				w.WriteHeader(http.StatusNoContent)
			}))
			id, status, err := probeClient(t, roots, server).Probe(t.Context(), probeNonce)
			if err == nil || id != "" || status != 0 || calls.Load() != 0 {
				t.Fatalf("Probe() = %q, %d, %v with %d requests", id, status, err, calls.Load())
			}
		})
	}
}

func TestProbeCancellationClosesIncompleteResponse(t *testing.T) {
	cert, roots := probeCertificate(t, probeHost)
	received := make(chan struct{})
	server := probeServer(t, cert, tls.VersionTLS13, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(requestIDHeader, probeID)
		w.Header().Set(NonceHeader, r.Header.Get(NonceHeader))
		w.Header().Set("Content-Length", "4")
		_, _ = io.WriteString(w, "a")
		w.(http.Flusher).Flush()
		close(received)
		<-r.Context().Done()
	}))
	client := probeClient(t, roots, server)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, _, err := client.Probe(ctx, probeNonce)
		finished <- err
	}()
	select {
	case <-received:
		cancel()
	case err := <-finished:
		t.Fatalf("Probe ended before cancellation: %v", err)
	}
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Probe() error = %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Probe did not return after cancellation")
	}
}

func TestProbeResponseFramingAndID(t *testing.T) {
	const nonceHeader = "Iori-Probe-Nonce: " + probeNonce + "\r\n"
	const ok = "HTTP/1.1 200 OK\r\n" + nonceHeader
	const idHeader = "Iori-Request-Id: " + probeID + "\r\n"
	const fixed = "Content-Length: 4\r\n\r\nbody"
	const chunked = "Transfer-Encoding: chunked\r\n\r\n"
	for _, tc := range []struct {
		name   string
		wire   string
		status int
	}{
		{name: "content length", wire: ok + idHeader + fixed, status: 200},
		{name: "chunked", wire: ok + idHeader + chunked + "4\r\nbody\r\n0\r\n\r\n", status: 200},
		{name: "no content", wire: "HTTP/1.1 204 No Content\r\n" + nonceHeader + idHeader + "\r\n", status: 204},
		{name: "missing nonce", wire: "HTTP/1.1 200 OK\r\n" + idHeader + fixed},
		{name: "earlier cached response", wire: "HTTP/1.1 200 OK\r\n" + "Iori-Probe-Nonce: " + probeID + "\r\n" + idHeader + fixed},
		{name: "duplicate nonce", wire: ok + nonceHeader + idHeader + fixed},
		{name: "comma-separated nonce", wire: "HTTP/1.1 200 OK\r\n" + "Iori-Probe-Nonce: " + probeNonce + "," + probeNonce + "\r\n" + idHeader + fixed},
		{name: "connection-scoped nonce", wire: ok + "Connection: close, iori-probe-nonce\r\n" + idHeader + fixed},
		{name: "missing ID", wire: ok + fixed},
		{name: "duplicate ID", wire: ok + idHeader + "iori-request-id: " + probeID + "\r\n" + fixed},
		{name: "coalesced IDs", wire: ok + "Iori-Request-Id: " + probeID + "," + probeID + "\r\n" + fixed},
		{name: "truncated ID", wire: ok + "Iori-Request-Id: " + probeID[:35] + "\r\n" + fixed},
		{name: "noncanonical ID", wire: ok + "Iori-Request-Id: " + strings.ToUpper(probeID) + "\r\n" + fixed},
		{name: "other UUID version", wire: ok + "Iori-Request-Id: bcd2057f-418c-71d8-8521-9716cea4925e\r\n" + fixed},
		{name: "other UUID variant", wire: ok + "Iori-Request-Id: bcd2057f-418c-41d8-0521-9716cea4925e\r\n" + fixed},
		{name: "connection-scoped ID", wire: ok + idHeader + "Connection: close, iori-request-id\r\n" + fixed},
		{name: "missing header terminator", wire: ok + idHeader + "Content-Length: 4\r\n"},
		{name: "truncated fixed length", wire: ok + idHeader + "Content-Length: 4\r\n\r\nbod"},
		{name: "truncated chunked", wire: ok + idHeader + chunked + "4\r\nbody\r\n"},
		{name: "close delimited", wire: ok + idHeader + "Connection: close\r\n\r\nbody"},
		{name: "conflicting framing", wire: ok + idHeader + "Content-Length: 5\r\n" + chunked + "4\r\nbody\r\n0\r\n\r\n"},
		{name: "duplicate length", wire: ok + idHeader + "Content-Length: 4\r\n" + fixed},
		{name: "oversize headers", wire: ok + idHeader + "X-Large: " + strings.Repeat("a", maxHeaders) + "\r\n" + fixed},
		{name: "oversize body", wire: ok + idHeader + fmt.Sprintf("Content-Length: %d\r\n\r\n", maxBody+1)},
		{name: "oversize chunks", wire: ok + idHeader + chunked + fmt.Sprintf("%x\r\n", maxBody+1) +
			strings.Repeat("a", maxBody+1) + "\r\n0\r\n\r\n"},
		{name: "trailing ID", wire: ok + chunked + "4\r\nbody\r\n0\r\n" + idHeader + "\r\n"},
		{name: "undeclared duplicate trailer ID", wire: ok + idHeader + chunked + "4\r\nbody\r\n0\r\n" + idHeader + "\r\n"},
		{name: "unexpected 204 content length", wire: "HTTP/1.1 204 No Content\r\n" + nonceHeader + idHeader + fixed},
		{name: "unsuccessful status", wire: "HTTP/1.1 503 Service Unavailable\r\n" + idHeader + fixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, status, err := readResponse(strings.NewReader(tc.wire), &http.Request{Method: http.MethodGet}, probeNonce)
			if tc.status == 0 {
				if err == nil || id != "" || status != 0 {
					t.Fatalf("readResponse() = %q, %d, %v", id, status, err)
				}
			} else if err != nil || id != probeID || status != tc.status {
				t.Fatalf("readResponse() = %q, %d, %v", id, status, err)
			}
		})
	}
}

func TestNewValidatesCanonicalEndpointAndRoots(t *testing.T) {
	_, roots := probeCertificate(t, probeHost)
	for _, endpoint := range []string{
		"", "http://edge.example.test/health", "HTTPS://edge.example.test/health", "https:edge.example.test/health",
		"https://other@edge.example.test/health", "https://edge.example.test/health?check",
		"https://edge.example.test/health#", "https://edge.example.test/health?", "https://edge.example.test:0/health",
		"https://edge.example.test:65536/health", "https://edge.example.test:0443/health", "https://edge.example.test:/health",
		"https://edge.example.test//health", "https://edge.example.test/a/../health", "https://edge.example.test/health%0D",
		"https://edge.example.test/a%2Fb", "https://edge.example.test/%68ealth", "https://edge.example.test/with space",
		"https://edge.example.test/health\\test", "https://edge.example.test/health\n", "https://edge.example.test./health",
		"https://EDGE.example.test/health", "https://localhost/health", "https://127.0.0.1/health", "https://[::1]/health",
		"https://edge.example.test/" + strings.Repeat("a", 512),
	} {
		t.Run(endpoint, func(t *testing.T) {
			if client, err := New(endpoint, roots); client != nil || !errors.Is(err, errEndpoint) {
				t.Fatalf("New() = %v, %v", client, err)
			}
		})
	}
	for _, endpoint := range []string{probeEndpoint, "https://" + probeHost, "https://" + probeHost + "/",
		"https://" + probeHost + ":443/application/", "https://" + probeHost + ":8443/health"} {
		if _, err := New(endpoint, roots); err != nil {
			t.Errorf("New(%q): %v", endpoint, err)
		}
	}
	for _, pool := range []*x509.CertPool{nil, x509.NewCertPool()} {
		if client, err := New(probeEndpoint, pool); client != nil || !errors.Is(err, errRoots) {
			t.Fatalf("New() = %v, %v", client, err)
		}
	}
}

func probeCertificate(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature,
	}
	leaf.Subject.CommonName = probeHost
	if dnsName != "" {
		leaf.DNSNames = []string{dnsName}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}, pool
}

func probeServer(t *testing.T, cert tls.Certificate, version uint16, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func probeClient(t *testing.T, roots *x509.CertPool, server *httptest.Server) *Client {
	t.Helper()
	client, err := New(probeEndpoint, roots)
	if err != nil {
		t.Fatal(err)
	}
	// Substitute loopback DNS resolution while keeping production SNI, CA, and Host checks.
	client.address = server.Listener.Addr().String()
	return client
}
