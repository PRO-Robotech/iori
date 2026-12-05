// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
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

func TestOwnerPostEnforcesEndpointAndResponseBoundary(t *testing.T) {
	var calls atomic.Int32
	config := testOwnerConfig(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.String() != testPath ||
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
	t.Cleanup(server.Close)
	serverCertificate := testCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: rootTemplate.NotBefore, NotAfter: rootTemplate.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{peer},
	}, root.Leaf, root.PrivateKey)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCertificate}, ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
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
