//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestDatabaseOpenBaoServingPeer(t *testing.T) {
	const host = kindidentity.OpenBaoServerName
	dns := []string{"openbao", "openbao.prt-openbao.svc", host}
	root := databaseOpenBaoTestCA(t, 1, "Iori Kind Root CA", nil)
	issuer := databaseOpenBaoTestCA(t, 2, "Iori Kind openbao-server CA", root)
	otherRoot := databaseOpenBaoTestCA(t, 3, "Iori Kind Root CA", nil)
	otherIssuer := databaseOpenBaoTestCA(t, 4, "Iori Kind openbao-server CA", root)
	first := databaseOpenBaoTestLeaf(t, 5, dns, issuer)
	rotated := databaseOpenBaoTestLeaf(t, 6, dns, issuer)
	otherLeaf := databaseOpenBaoTestLeaf(t, 7, dns, otherIssuer)
	incompleteSAN := databaseOpenBaoTestLeaf(t, 8, []string{host}, issuer)
	missingIssuer := *first
	missingIssuer.Certificate = [][]byte{first.Leaf.Raw}
	wrongChain := *first
	wrongChain.Certificate = [][]byte{first.Leaf.Raw, otherIssuer.Leaf.Raw}
	issuerPEM, rootPEM := databaseOpenBaoTestPEM(issuer), databaseOpenBaoTestPEM(root)
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Leaf)
	broadRoots := roots.Clone()
	broadRoots.AddCert(root.Leaf)
	platformRoot := x509.NewCertPool()
	platformRoot.AddCert(root.Leaf)

	var serving atomic.Pointer[tls.Certificate]
	serving.Store(first)
	server := databaseOpenBaoTestServer(t, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return serving.Load(), nil },
		ClientAuth:     tls.RequestClientCert,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 0 {
				t.Error("chain discovery sent a client certificate")
			}
			return nil
		},
	})
	var firstPin [sha256.Size]byte
	for _, want := range []*tls.Certificate{first, rotated} {
		serving.Store(want)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		leaf, err := databaseOpenBaoServingPeer(ctx, server.Listener.Addr().String(), host, roots, issuerPEM, rootPEM)
		cancel()
		if err != nil || !want.Leaf.Equal(leaf) {
			t.Fatalf("expected listener leaf %s, got %v", want.Leaf.SerialNumber, err)
		}
		pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if pin == firstPin {
			t.Fatal("accepted a stale serving key after rotation")
		}
		firstPin = pin
	}

	legacy := databaseOpenBaoTestServer(t, &tls.Config{Certificates: []tls.Certificate{*first}, MaxVersion: tls.VersionTLS12})
	for _, tc := range []struct {
		name, host string
		server     *httptest.Server
		pair       *tls.Certificate
		roots      *x509.CertPool
		rootPEM    []byte
	}{
		{"wrong DNS name", "other.example", server, first, roots, rootPEM},
		{"TLS 1.2", host, legacy, first, roots, rootPEM},
		{"platform root as transport trust", host, server, first, platformRoot, rootPEM},
		{"extra transport anchor", host, server, first, broadRoots, rootPEM},
		{"different platform root", host, server, first, roots, databaseOpenBaoTestPEM(otherRoot)},
		{"different issuer under platform root", host, server, otherLeaf, roots, rootPEM},
		{"valid leaf with wrong presented issuer", host, server, &wrongChain, roots, rootPEM},
		{"omitted presented issuer", host, server, &missingIssuer, roots, rootPEM},
		{"valid DNS without exact serving role", host, server, incompleteSAN, roots, rootPEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serving.Store(tc.pair)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			leaf, err := databaseOpenBaoServingPeer(ctx, tc.server.Listener.Addr().String(), tc.host, tc.roots, issuerPEM, tc.rootPEM)
			if err == nil || leaf != nil {
				t.Fatalf("accepted unverified peer %v", leaf)
			}
		})
	}
}

func TestDatabaseDataTrustRequiresOneServingCertificateSource(t *testing.T) {
	dir := t.TempDir()
	root := databaseOpenBaoTestCA(t, 1, "Iori Kind Root CA", nil)
	issuer := databaseOpenBaoTestCA(t, 2, "Iori Kind openbao-server CA", root)
	dns := []string{"openbao", "openbao.prt-openbao.svc", kindidentity.OpenBaoServerName}
	leaf := databaseOpenBaoTestLeaf(t, 3, dns, issuer)
	issuerPEM := databaseOpenBaoTestPEM(issuer)
	chain := append(databaseOpenBaoTestPEM(leaf), issuerPEM...)
	cfg := databaseDataProfileConfig{
		RootCAFile:             writeFile(t, dir, "root.crt", databaseOpenBaoTestPEM(root), 0o600),
		ServingCAFile:          writeFile(t, dir, "issuer.crt", issuerPEM, 0o600),
		ServingCertificateFile: writeFile(t, dir, "server.crt", chain, 0o600),
		ClientCAFile:           writeFile(t, dir, "client-ca.crt", issuerPEM, 0o600),
		KubernetesCAFile:       filepath.Join(dir, "kube-ca.crt"),
		KubernetesTokenFile:    filepath.Join(dir, "kube-token"),
		ProbeTokenFile:         filepath.Join(dir, "probe-token"),
		Lease: DatabaseDataLeaseClientConfig{
			ClientKeyFile:          filepath.Join(dir, "lease.key"),
			ClientCertificateFile:  filepath.Join(dir, "lease-client.crt"),
			LeasePublicKeyFile:     filepath.Join(dir, "lease-pub.key"),
			ServingCertificateFile: filepath.Join(dir, "lease-server.crt"),
		},
	}
	upstream := vaultRouteUpstream{Origin: "https://" + kindidentity.OpenBaoServerName + ":8200", CAFile: cfg.ServingCAFile, OpenBao: &vaultRouteOpenBao{}}
	for _, tc := range []struct {
		name, source, file string
		want               error
	}{
		{"installed file", "", cfg.ServingCertificateFile, nil},
		{"explicit file", "file", cfg.ServingCertificateFile, nil},
		{"file missing on disk", "file", filepath.Join(dir, "missing.crt"), dborderowner.ErrUnavailable},
		{"file mode without path", "", "", dborderowner.ErrInvalid},
		{"relative path", "file", "server.crt", dborderowner.ErrInvalid},
		{"both sources", "tls", cfg.ServingCertificateFile, dborderowner.ErrInvalid},
		{"unknown source", "auto", cfg.ServingCertificateFile, dborderowner.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := cfg
			profile.ServingCertificateSource, profile.ServingCertificateFile = tc.source, tc.file
			trust, err := profile.trust(t.Context(), upstream, time.Second)
			if !errors.Is(err, tc.want) {
				t.Fatalf("trust returned %v, want %v", err, tc.want)
			}
			if tc.want == nil && trust.serverPin != sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo) {
				t.Fatal("file trust returned a different serving key")
			}
		})
	}
}

func databaseOpenBaoTestServer(t *testing.T, config *tls.Config) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("chain discovery sent an HTTP request")
	}))
	server.TLS = config
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func databaseOpenBaoTestCA(t *testing.T, serial int64, name string, parent *tls.Certificate) *tls.Certificate {
	t.Helper()
	validity := 30 * 24 * time.Hour
	pathLen := 0
	if parent == nil {
		validity = 90 * 24 * time.Hour
		pathLen = 1
	}
	return databaseOpenBaoTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(validity),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: pathLen, MaxPathLenZero: parent != nil,
	}, parent)
}

func databaseOpenBaoTestLeaf(t *testing.T, serial int64, dns []string, parent *tls.Certificate) *tls.Certificate {
	t.Helper()
	return databaseOpenBaoTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: dns,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, parent)
}

func databaseOpenBaoTestCertificate(t *testing.T, template *x509.Certificate, parent *tls.Certificate) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, signer := template, key
	if parent != nil {
		issuer, signer = parent.Leaf, parent.PrivateKey.(*ecdsa.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pair := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if !template.IsCA {
		pair.Certificate = append(pair.Certificate, issuer.Raw)
	}
	return pair
}

func databaseOpenBaoTestPEM(cert *tls.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Leaf.Raw})
}
