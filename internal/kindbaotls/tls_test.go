// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindbaotls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestOpenBaoServingTLSHandoff(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	bootstrap, issued, trust := t.TempDir(), t.TempDir(), t.TempDir()
	active := filepath.Join(t.TempDir(), "tls.pem")
	root, rootKey := tlsFixtureCA(t, "Iori Kind Root CA", 1, 1, now.Add(-time.Hour), 365*24*time.Hour, nil, nil)
	issuer, issuerKey := tlsFixtureCA(t, "Iori Kind openbao-server CA", 2, 0, now.Add(-30*time.Minute), 90*24*time.Hour, root, rootKey)
	bootstrapKey, servingKey := tlsFixtureKey(t), tlsFixtureKey(t)
	bootLeaf := tlsFixtureBootstrapLeaf(t, 4, now.Add(-time.Minute), bootstrapKey)
	tlsFixtureWrite(t, bootstrap, "tls.crt", certPEM(bootLeaf))
	tlsFixtureWrite(t, bootstrap, "tls.key", keyPEM(t, bootstrapKey))
	tlsFixtureWrite(t, trust, rootFile, certPEM(root))
	tlsFixtureWrite(t, trust, issuerFile, certPEM(issuer))
	if err := prepare(bootstrap, issued, trust, active, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, active, bootLeaf)
	listener := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != healthPath {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	listener.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := tls.LoadX509KeyPair(active, active)
		return &pair, err
	}}
	listener.StartTLS()
	t.Cleanup(listener.Close)
	issue := func(serial int64, start time.Time) *x509.Certificate {
		leaf := tlsFixtureLeaf(t, serial, start, issuer, issuerKey, servingKey)
		tlsFixtureWrite(t, issued, "tls.crt", certPEM(leaf))
		tlsFixtureWrite(t, issued, "tls.key", keyPEM(t, servingKey))
		tlsFixtureWrite(t, trust, "openbao-server.crt", certPEM(leaf))
		return leaf
	}
	verifyServing := func() error {
		chain, err := os.ReadFile(filepath.Join(trust, "openbao-server.crt"))
		if err != nil {
			return err
		}
		return kindidentity.VerifyOpenBaoServing(t.Context(), listener.URL, time.Now(), chain, certPEM(issuer), certPEM(root))
	}
	first := issue(5, now.Add(-time.Minute))
	if err := verifyServing(); err == nil {
		t.Fatal("accepted an issued file while the live listener used bootstrap TLS")
	}
	if err := refreshServing(issued, trust, active, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, active, first)
	if err := verifyServing(); err != nil {
		t.Fatal(err)
	}
	renewed := issue(6, now.Add(-time.Minute))
	if err := verifyServing(); err == nil || !strings.Contains(err.Error(), "different serving certificate") {
		t.Fatalf("same-key renewal must be confirmed from the live leaf: %v", err)
	}
	restarted := filepath.Join(t.TempDir(), "tls.pem")
	if err := prepare(bootstrap, issued, trust, restarted, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, restarted, renewed)
	issue(7, now.Add(-25*time.Hour))
	if err := refreshServing(issued, trust, active, now); err == nil {
		t.Fatal("installed an expired leaf")
	}
	assertActiveLeaf(t, active, first)
	if err := prepare(bootstrap, issued, trust, restarted, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, restarted, bootLeaf)
}

func TestBootstrapRotationBeforeCommissioningAndNoWorkingDowngrade(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	bootstrap, issued, trust := t.TempDir(), t.TempDir(), t.TempDir()
	active := filepath.Join(t.TempDir(), "tls.pem")
	firstKey, nextKey := tlsFixtureKey(t), tlsFixtureKey(t)
	first := tlsFixtureBootstrapLeaf(t, 10, now.Add(-time.Minute), firstKey)
	tlsFixtureWrite(t, bootstrap, "tls.crt", certPEM(first))
	tlsFixtureWrite(t, bootstrap, "tls.key", keyPEM(t, firstKey))
	if err := prepare(bootstrap, issued, trust, active, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, active, first)
	next := tlsFixtureBootstrapLeaf(t, 11, now.Add(-time.Minute), nextKey)
	tlsFixtureWrite(t, bootstrap, "tls.crt", certPEM(next))
	if err := refreshActive(bootstrap, issued, trust, active, now); err == nil {
		t.Fatal("staged a mixed bootstrap projection")
	}
	assertActiveLeaf(t, active, first)
	tlsFixtureWrite(t, bootstrap, "tls.key", keyPEM(t, nextKey))
	if err := refreshActive(bootstrap, issued, trust, active, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, active, next)
	root, rootKey := tlsFixtureCA(t, "Iori Kind Root CA", 12, 1, now.Add(-time.Hour), 365*24*time.Hour, nil, nil)
	issuer, issuerKey := tlsFixtureCA(t, "Iori Kind openbao-server CA", 13, 0, now.Add(-30*time.Minute), 90*24*time.Hour, root, rootKey)
	tlsFixtureWrite(t, trust, rootFile, certPEM(root))
	tlsFixtureWrite(t, trust, issuerFile, certPEM(issuer))
	workingKey := tlsFixtureKey(t)
	working := tlsFixtureLeaf(t, 14, now.Add(-time.Minute), issuer, issuerKey, workingKey)
	tlsFixtureWrite(t, issued, "tls.crt", certPEM(working))
	tlsFixtureWrite(t, issued, "tls.key", keyPEM(t, workingKey))
	if err := refreshActive(bootstrap, issued, trust, active, now); err != nil {
		t.Fatal(err)
	}
	assertActiveLeaf(t, active, working)
	tlsFixtureWrite(t, issued, "tls.key", keyPEM(t, nextKey))
	if err := refreshActive(bootstrap, issued, trust, active, now); err == nil {
		t.Fatal("working TLS failure was hidden by a bootstrap downgrade")
	}
	assertActiveLeaf(t, active, working)
}

func tlsFixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func tlsFixtureCA(t *testing.T, name string, serial int64, pathLen int, start time.Time, lifetime time.Duration, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := tlsFixtureKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: start, NotAfter: start.Add(lifetime),
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, signer = template, key
	}
	return tlsFixtureCert(t, template, parent, signer, key), key
}

func tlsFixtureLeaf(t *testing.T, serial int64, start time.Time, parent *x509.Certificate, signer, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: start, NotAfter: start.Add(24 * time.Hour),
		DNSNames:    []string{"openbao", "openbao.prt-openbao.svc", kindidentity.OpenBaoServerName},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return tlsFixtureCert(t, template, parent, signer, key)
}

func tlsFixtureBootstrapLeaf(t *testing.T, serial int64, start time.Time, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: kindidentity.OpenBaoServerName},
		NotBefore:             start,
		NotAfter:              start.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		DNSNames:              []string{"openbao", "openbao.prt-openbao.svc", kindidentity.OpenBaoServerName},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return tlsFixtureCert(t, template, template, key, key)
}

func tlsFixtureCert(t *testing.T, template, parent *x509.Certificate, signer, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func certPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func tlsFixtureWrite(t *testing.T, directory, name string, content []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertActiveLeaf(t *testing.T, active string, expected *x509.Certificate) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(active, active)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !expected.Equal(leaf) {
		t.Fatal("unexpected staged OpenBao serving leaf")
	}
}
