// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenBaoBootstrapReadsOnlyBoundPublicCertificates(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey, serverKey := newKey(), newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "openbao-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	issue := func(template *x509.Certificate, subject, signer *ecdsa.PrivateKey) []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &subject.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	root := issue(ca, caKey, caKey)
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"},
	}
	check := func(t *testing.T, caPEM, serverPEM []byte, ok bool) {
		t.Helper()
		dir := t.TempDir()
		for name, data := range map[string][]byte{"openbao-ca.crt": caPEM, "openbao.crt": serverPEM} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := verifyBootstrapTLS(dir, now); (err == nil) != ok {
			t.Fatalf("expected success=%v, got %v", ok, err)
		}
	}
	valid := issue(&leaf, serverKey, caKey)
	check(t, root, valid, true)
	check(t, root, append(append([]byte{}, valid...), root...), false)
	check(t, append([]byte("unexpected preamble\n"), root...), valid, false)
	check(t, root, issue(&leaf, serverKey, newKey()), false)
	check(t, root, issue(&leaf, caKey, caKey), false)
	check(t, root, root, false)
	expired := leaf
	expired.NotAfter = now
	check(t, root, issue(&expired, serverKey, caKey), false)
	client := leaf
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	check(t, root, issue(&client, serverKey, caKey), false)
	leaf.DNSNames = leaf.DNSNames[1:]
	check(t, root, issue(&leaf, serverKey, caKey), false)
}

func TestProjectionRejectsFormerSecretWriters(t *testing.T) {
	for _, namespace := range []string{"prt-iori", "prt-kaname", "prt-envoy", "prt-zot", "prt-cnpg"} {
		cfg := ProjectionConfig{Version: 1, APIServiceIP: "10.96.0.1", Namespace: namespace}
		if err := ProjectKeys(t.Context(), cfg); err == nil || err.Error() != "invalid OpenBao bootstrap certificate configuration" {
			t.Fatalf("expected refusal before file or API access for %s, got %v", namespace, err)
		}
	}
}
