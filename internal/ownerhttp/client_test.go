// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testPeer = "spiffe://infra.example/owners/metadata"
	testPath = "/v1/metadata/read"
)

func TestOwnerPostAuthorizedStatusOmitsFailureBody(t *testing.T) {
	var calls atomic.Int32
	config := testOwnerConfigFor(t, true, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.ProtoMajor != 2 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			len(r.Header.Values("Idempotency-Key")) != 0 {
			t.Error("unexpected credentials or transport for the status call")
		}
		var scenario string
		if err := json.NewDecoder(r.Body).Decode(&scenario); err != nil {
			t.Error(err)
			return
		}
		if scenario == "owner-denied" {
			if len(r.Header.Values("Authorization")) != 0 {
				t.Error("mTLS-only status call forwarded a bearer")
			}
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, strings.Repeat("private dependency", 100))
			return
		}
		if r.Header.Get("Authorization") != "Bearer guard.original" {
			t.Error("authorized status call lost its original bearer")
		}
		w.Header().Set("Content-Type", "application/json")
		switch scenario {
		case "conflict":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, strings.Repeat("private dependency", 100))
		case "redirect":
			w.Header().Set("Location", "/foreign")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "oversized":
			_, _ = io.WriteString(w, strings.Repeat(" ", 100)+`{}`)
		default:
			_, _ = io.WriteString(w, `{"confirmed":true}`)
		}
	})
	config.RequireHTTP2 = true
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		scenario string
		code     int
		body     string
		err      error
	}{
		{"success", http.StatusOK, `{"confirmed":true}`, nil},
		{"conflict", http.StatusConflict, "", nil},
		{"redirect", 0, "", ErrUnavailable},
		{"oversized", 0, "", ErrInvalidResponse},
	} {
		raw, code, err := client.PostAuthorizedStatus(t.Context(), []byte(`"`+test.scenario+`"`), "guard.original")
		if code != test.code || string(raw) != test.body || err != test.err {
			t.Fatalf("%s status response = %d, body length %d, err %v", test.scenario, code, len(raw), err)
		}
	}
	raw, code, err := client.PostStatus(t.Context(), []byte(`"owner-denied"`))
	if code != http.StatusPreconditionFailed || len(raw) != 0 || err != nil {
		t.Fatalf("mTLS-only status response = %d, body length %d, err %v", code, len(raw), err)
	}
	if calls.Load() != 5 {
		t.Fatal("transport repeated a request or followed a redirect")
	}
}

func TestOwnerPostEnforcesEndpointAndResponseBoundary(t *testing.T) {
	var calls atomic.Int32
	config := testOwnerConfig(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.String() != testPath || r.ProtoMajor != 1 ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Accept") != "application/json" ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.DidResume {
			t.Error("request used an unexpected endpoint, HTTP shape or transport")
		}
		var scenario string
		if err := json.NewDecoder(r.Body).Decode(&scenario); err != nil {
			t.Error("request did not contain the test scenario")
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		switch scenario {
		case "valid":
			_, _ = io.WriteString(w, `{"allowed":true}`)
		case "duplicate type":
			w.Header().Add("Content-Type", "application/json")
		case "incorrect charset":
			w.Header().Set("Content-Type", "application/json; charset=latin1")
		case "encoded":
			w.Header().Set("Content-Encoding", "gzip")
		case "malformed JSON":
			_, _ = io.WriteString(w, `{}{}`)
		case "declared oversized":
			_, _ = io.WriteString(w, strings.Repeat(" ", 100)+`{}`)
		case "streamed oversized":
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, strings.Repeat(" ", 100)+`{}`)
		case "redirect":
			w.Header().Set("Location", "/unconfigured")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "outage":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "connection closed":
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error("fixture could not discard a connection")
				return
			}
			_ = conn.Close()
		default:
			t.Error("unknown test scenario")
		}
	})
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		wantErr error
	}{
		{"valid", nil},
		{"duplicate type", ErrInvalidResponse},
		{"incorrect charset", ErrInvalidResponse},
		{"encoded", ErrInvalidResponse},
		{"malformed JSON", ErrInvalidResponse},
		{"declared oversized", ErrInvalidResponse},
		{"streamed oversized", ErrInvalidResponse},
		{"redirect", ErrUnavailable},
		{"outage", ErrUnavailable},
		{"connection closed", ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := calls.Load()
			payload, err := json.Marshal(test.name)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := client.Post(t.Context(), payload)
			if err != test.wantErr {
				t.Fatalf("Post error = %v, want %v", err, test.wantErr)
			}
			if calls.Load() != before+1 {
				t.Fatal("request was repeated or followed a redirect")
			}
			if err == nil && string(raw) != `{"allowed":true}` {
				t.Fatal("valid authority response was changed")
			}
			if err != nil && raw != nil {
				t.Fatal("error exposed an authority response body")
			}
		})
	}
}

func TestOwnerPostAuthorizedRequiresHTTP2AndDoesNotReplay(t *testing.T) {
	var calls atomic.Int32
	config := testOwnerConfigFor(t, true, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" ||
			len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "Bearer effect.original" ||
			len(r.Header.Values("Idempotency-Key")) != 0 {
			t.Error("request did not use its original bearer and verified h2 mTLS")
		}
		var scenario string
		if err := json.NewDecoder(r.Body).Decode(&scenario); err != nil {
			t.Error("request did not contain the test scenario")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch scenario {
		case "claim":
			_, _ = io.WriteString(w, `{"reserved":true}`)
		case "confirmed":
			w.WriteHeader(http.StatusNoContent)
		case "denied":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"reserved":true}`)
		case "redirect":
			w.Header().Set("Location", "/unconfigured")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "stream reset":
			panic(http.ErrAbortHandler)
		default:
			t.Error("unexpected test scenario")
		}
	})
	config.RequireHTTP2 = true
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	const token = "effect.original"
	if raw, err := client.PostAuthorized(t.Context(), []byte(`"claim"`), token); err != nil || string(raw) != `{"reserved":true}` {
		t.Fatalf("authenticated h2 JSON call unsuccessful: %v", err)
	}
	if err := client.PostAuthorizedNoContent(t.Context(), []byte(`"confirmed"`), token); err != nil {
		t.Fatalf("authenticated h2 204 call unsuccessful: %v", err)
	}
	for _, name := range []string{"denied", "redirect", "stream reset"} {
		before := calls.Load()
		payload, _ := json.Marshal(name)
		if raw, err := client.PostAuthorized(t.Context(), payload, token); err != ErrUnavailable || raw != nil || calls.Load() != before+1 {
			t.Fatalf("%s exposed a reply, repeated a request, or changed the error: %v", name, err)
		}
	}
	if err := client.PostAuthorizedNoContent(t.Context(), []byte(`"confirmed"`), "effect\r\ninvalid"); err != ErrInvalidRequest || calls.Load() != 5 {
		t.Fatalf("malformed bearer reached the h2 authority: %v", err)
	}
	config = testOwnerConfig(t, func(http.ResponseWriter, *http.Request) {
		t.Error("h2 request fell back to HTTP/1.1")
	})
	config.RequireHTTP2 = true
	client, err = New(config)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := client.PostAuthorized(t.Context(), []byte(`"claim"`), token); err != ErrUnavailable || raw != nil {
		t.Fatalf("HTTP/1.1 endpoint accepted an h2-only request: %v", err)
	}
}

func TestOwnerHTTP2UsesDefaultHTTPSPort(t *testing.T) {
	config := testOwnerConfig(t, func(http.ResponseWriter, *http.Request) {})
	config.RequireHTTP2 = true
	for _, origin := range []string{"https://authority.example", "https://authority.example:443"} {
		config.Origin = origin
		client, err := New(config)
		if err != nil {
			t.Fatal(err)
		}
		if got := client.http.Transport.(*ownerSingleConnTransport).address; got != "authority.example:443" {
			t.Fatalf("HTTPS origin %q dialed %q", origin, got)
		}
	}
}

func TestOwnerPostRejectsInvalidConfigurationAndPayload(t *testing.T) {
	config := testOwnerConfig(t, func(http.ResponseWriter, *http.Request) {
		t.Error("authority received an invalid request")
	})
	for _, test := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"origin path", func(c *Config) { c.Origin += "/request" }},
		{"absolute URL path", func(c *Config) { c.Path = "//third-party.example/path" }},
		{"escaped path", func(c *Config) { c.Path = "/v1/%2e%2e/read" }},
		{"dot path", func(c *Config) { c.Path = "/v1/../read" }},
		{"query", func(c *Config) { c.Path = "/v1/read?option=value" }},
		{"noncanonical peer", func(c *Config) { c.PeerURI += "#" }},
		{"empty trust roots", func(c *Config) { c.RootCAs = x509.NewCertPool() }},
		{"missing client credential", func(c *Config) { c.ClientCertificate = tls.Certificate{} }},
		{"obsolete TLS version", func(c *Config) { c.MinTLSVersion = tls.VersionTLS11 }},
		{"unbounded time", func(c *Config) { c.Timeout = 0 }},
		{"unbounded response", func(c *Config) { c.ResponseLimit = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := config
			test.mutate(&config)
			if _, err := New(config); err != ErrInvalidConfig {
				t.Fatalf("New error = %v, want %v", err, ErrInvalidConfig)
			}
		})
	}
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{nil, []byte(`{}{}`), []byte(strings.Repeat(" ", config.RequestLimit) + `{}`)} {
		if raw, err := client.Post(t.Context(), payload); raw != nil || err != ErrInvalidRequest {
			t.Fatalf("invalid request error = %v, want %v", err, ErrInvalidRequest)
		}
	}
}

func testOwnerConfig(t *testing.T, handler http.HandlerFunc) Config {
	t.Helper()
	return testOwnerConfigFor(t, false, handler)
}

func testOwnerConfigFor(t *testing.T, enableHTTP2 bool, handler http.HandlerFunc) Config {
	t.Helper()
	return testOwnerTLSConfig(t, enableHTTP2, tls.RequireAndVerifyClientCert, handler)
}

func testOwnerTLSConfig(t *testing.T, enableHTTP2 bool, auth tls.ClientAuthType, handler http.HandlerFunc) Config {
	t.Helper()
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root := testCertificate(t, rootTemplate, rootTemplate, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root.Leaf)

	peer, err := url.Parse(testPeer)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = enableHTTP2
	t.Cleanup(server.Close)
	serverCertificate := testCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: rootTemplate.NotBefore, NotAfter: rootTemplate.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{peer},
	}, root.Leaf, root.PrivateKey)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCertificate}, ClientCAs: roots,
		ClientAuth: auth, MinVersion: tls.VersionTLS12,
	}
	server.StartTLS()
	clientCertificate := testCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: rootTemplate.NotBefore, NotAfter: rootTemplate.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, root.Leaf, root.PrivateKey)
	return Config{
		Origin: server.URL, Path: testPath, PeerURI: testPeer, RootCAs: roots, ClientCertificate: clientCertificate,
		Timeout: 2 * time.Second, RequestLimit: 64, ResponseLimit: 32,
	}
}

func testCertificate(t *testing.T, template, parent *x509.Certificate, issuer any) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if issuer == nil {
		issuer = key
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, Leaf: leaf, PrivateKey: key}
}

func TestFederatedClientBindsRotatingBearerToOneTLSOriginAndPath(t *testing.T) {
	var n atomic.Int32
	config := testOwnerTLSConfig(t, false, tls.NoClientCert, func(w http.ResponseWriter, r *http.Request) {
		count := n.Add(1)
		if count > 2 || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) > 0 || r.URL.Path != testPath ||
			len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") != "Bearer "+[]string{"first.token", "next.token"}[count-1] {
			t.Error("unexpected transport, path or credential")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	})
	cert := config.ClientCertificate
	config.ClientCertificate = tls.Certificate{}
	config.MinTLSVersion = tls.VersionTLS13
	token := "first.token"
	config.Federation = &Federation{Audience: config.Origin, ServerURI: config.PeerURI, Permits: func(path string) bool { return path == testPath },
		Credential: func(context.Context) (string, error) { return token, nil }}
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tokenValue := range []string{"first.token", "next.token"} {
		token = tokenValue
		if _, err := client.Post(t.Context(), []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.PostAuthorized(t.Context(), []byte("{}"), "foreign.token"); err == nil {
		t.Fatal("accepted caller-supplied bearer")
	}
	token = ""
	if _, err := client.Post(t.Context(), []byte("{}")); err == nil || n.Load() != 2 {
		t.Fatal("failed to reject empty bearer locally")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Path = "/v1/other" }, func(c *Config) { c.Origin = "https://foreign.invalid" },
		func(c *Config) { c.PeerURI = "spiffe://infra.example/other" }, func(c *Config) { c.ClientCertificate = cert },
		func(c *Config) { c.MinTLSVersion = tls.VersionTLS12 }, func(c *Config) { c.Federation = nil },
	} {
		altered := config
		change(&altered)
		if _, err := New(altered); err == nil {
			t.Fatal("accepted unintended audience, route, mixed credential or weak TLS")
		}
	}
}
