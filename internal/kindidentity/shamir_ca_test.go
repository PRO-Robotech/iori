// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestOpenBaoCARootsAcceptsOnlyCurrentCACertificates(t *testing.T) {
	now := time.Now()
	ca := fixtureOpenBaoCA(t, now, true)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("sample")})
	badBlock := []byte("-----BEGIN CERTIFICATE-----\ninvalid PEM\n")
	for _, tc := range []struct {
		name   string
		bundle []byte
		time   time.Time
		valid  bool
	}{
		{"CA", ca, now, true},
		{"bundle", bytes.Join([][]byte{ca, ca}, nil), now, true},
		{"no certificate", nil, now, false},
		{"non-CA certificate", fixtureOpenBaoCA(t, now, false), now, false},
		{"expired certificate", ca, now.Add(2 * time.Hour), false},
		{"extra key", bytes.Join([][]byte{ca, key}, nil), now, false},
		{"invalid block preceding a certificate", bytes.Join([][]byte{badBlock, key, ca}, nil), now, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots, err := openBaoCARoots(tc.bundle, tc.time)
			if (err == nil && roots != nil) != tc.valid {
				t.Fatal("unexpected TLS CA validation result")
			}
		})
	}
}

func TestApplicationPublisherPublicTrustAcceptsOnlyP256PKIX(t *testing.T) {
	namespace, release, path := publicTrustTarget("application-publisher-public")
	if namespace != "prt-oci-publish" || release != "application-publisher" ||
		path != "/api/v1/namespaces/prt-oci-publish/configmaps/application-publisher-public" {
		t.Fatal("unexpected application publisher key destination")
	}
	private := kindPKITestKey(t)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if !validApplicationPublisherPublicPEM(key) {
		t.Fatal("refused the expected signing public key")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{
		"",
		key + key,
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384DER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: privateDER})),
		key + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})),
	} {
		if validApplicationPublisherPublicPEM(wrong) {
			t.Fatal("accepted an unexpected public key format")
		}
	}
}

func fixtureOpenBaoCA(t *testing.T, now time.Time, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("could not generate the test certificate key")
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Shamir fixture"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("could not generate the test certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
