// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestManifestHistoryReadbackBindsTLSAndExactRuntimeLifetime(t *testing.T) {
	const caller = "spiffe://test/sampler"
	const authority = "spiffe://test/history"
	fixture := newManifestFixture()
	handler, err := NewManifestBirthHandler(fixture.scope, caller, time.Second, fixture)
	if err != nil {
		t.Fatal(err)
	}
	clientCert := manifestTestTLS(t, caller, x509.ExtKeyUsageClientAuth)
	wrongCert := manifestTestTLS(t, "spiffe://test/other", x509.ExtKeyUsageClientAuth)
	serverCert := manifestTestTLS(t, authority, x509.ExtKeyUsageServerAuth)
	callers := x509.NewCertPool()
	callers.AddCert(clientCert.Leaf)
	callers.AddCert(wrongCert.Leaf)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: callers}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	config := ownerhttp.Config{Origin: server.URL, PeerURI: authority, ClientCertificate: clientCert, RootCAs: roots, Timeout: time.Second}
	read := func(cfg ownerhttp.Config, key ManifestBirthKey) (ManifestBirth, error) {
		client, err := NewManifestBirthClient(key.Scope, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return client.ReadManifestBirth(t.Context(), key)
	}
	if got, err := read(config, fixture.birth.Key); err != nil || got != fixture.birth || fixture.historyCalls != 1 {
		t.Fatalf("manifest history = %+v, %v; reads=%d", got, err, fixture.historyCalls)
	}
	wrong := config
	wrong.ClientCertificate = wrongCert
	if _, err := read(wrong, fixture.birth.Key); !errors.Is(err, ErrRuntimeUnavailable) || fixture.historyCalls != 1 {
		t.Fatalf("wrong peer reached history: %v; reads=%d", err, fixture.historyCalls)
	}
	stale := fixture.birth.Key
	stale.Scope.RuntimeEpoch = "retired"
	if _, err := read(config, stale); !errors.Is(err, ErrRuntimeUnavailable) || fixture.historyCalls != 1 {
		t.Fatalf("wrong runtime epoch reached history: %v; reads=%d", err, fixture.historyCalls)
	}
	wrong = config
	wrong.PeerURI = "spiffe://test/other-history"
	if _, err := read(wrong, fixture.birth.Key); !errors.Is(err, ErrRuntimeUnavailable) || fixture.historyCalls != 1 {
		t.Fatalf("wrong authority reached history: %v; reads=%d", err, fixture.historyCalls)
	}
}

func manifestTestTLS(t *testing.T, uri string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: uri},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{identity},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, Leaf: leaf, PrivateKey: private}
}
