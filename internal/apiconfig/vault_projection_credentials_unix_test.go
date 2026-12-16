//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestOpenBaoProjectionReadbackV2AcceptsRenewedCertificate(t *testing.T) {
	now := time.Now()
	root := newProjectionTestCA(t, "platform root", 1, now, nil)
	issuer := newProjectionTestCA(t, "Iori Kind projection-client CA", 2, now, &root)
	dir := protectedFixtureDir(t)
	issuerFile := writeFile(t, dir, "projection-client.ca.crt", issuer.pem, 0440)
	cfg, readback := projectionReadbackV2Fixture("proof", issuerFile)
	auth := cfg.Vault.OpenBaoCertificateAuth
	proof := readback.Workloads["proof"]
	key := newProjectionTestKey(t)
	template := projectionTestLeaf(proof.Metadata.Role, 3, now)
	first, firstPEM := issuer.issue(t, template, key, root.pem)
	auth.Metadata.KeyFile = writeFile(t, dir, "metadata.key", signingKeyPEM(t, key), 0400)
	auth.Metadata.CertificateFile = writeFile(t, dir, "metadata.crt", firstPEM, 0440)
	pin := projectionSPKI(first)
	proof.Metadata.CertificateSPKISHA256 = &pin

	profileKey := newProjectionTestKey(t)
	profile, profilePEM := issuer.issue(t, projectionTestLeaf(proof.ProfileRead.Role, 4, now), profileKey, root.pem)
	auth.ProfileRead.KeyFile = writeFile(t, dir, "profile.key", signingKeyPEM(t, profileKey), 0400)
	auth.ProfileRead.CertificateFile = writeFile(t, dir, "profile.crt", profilePEM, 0440)
	profilePin := projectionSPKI(profile)
	proof.ProfileRead.CertificateSPKISHA256 = &profilePin
	readback.Workloads["proof"] = proof
	writeProjectionReadback(t, &cfg, readback)
	if err := cfg.loadOpenBaoReadback(); err != nil {
		t.Fatal(err)
	}
	initial, err := cfg.loadOpenBaoProjectionCertificateAuth()
	if err != nil || initial.Metadata.EntityID != proof.Metadata.EntityID ||
		initial.ProfileRead.EntityID != proof.ProfileRead.EntityID {
		t.Fatalf("could not load the v2 role identities: %v", err)
	}

	template.SerialNumber = big.NewInt(5)
	template.NotAfter = now.Add(2 * time.Hour)
	next, nextPEM := issuer.issue(t, template, key, root.pem)
	replacement := writeFile(t, dir, "renewed.crt", nextPEM, 0440)
	if err := os.Rename(replacement, auth.Metadata.CertificateFile); err != nil {
		t.Fatal(err)
	}
	renewed, err := cfg.loadOpenBaoProjectionCertificateAuth()
	if err != nil || renewed.Metadata.EntityID != initial.Metadata.EntityID ||
		renewed.Metadata.Policy != initial.Metadata.Policy || !renewed.Metadata.Certificate.Leaf.Equal(next) ||
		initial.Metadata.Certificate.Leaf.Equal(next) || projectionSPKI(next) != pin {
		t.Fatalf("renewed certificate did not preserve its installed v2 identity: %v", err)
	}
	auth.readbackVersion = 1
	if _, err := cfg.loadOpenBaoProjectionCertificateAuth(); err == nil {
		t.Fatal("a v1 consumer accepted the v2 issuer")
	}
}

func TestOpenBaoProjectionV2RejectsInvalidLeafOrChain(t *testing.T) {
	now := time.Now()
	root := newProjectionTestCA(t, "platform root", 1, now, nil)
	issuer := newProjectionTestCA(t, "Iori Kind projection-client CA", 2, now, &root)
	other := newProjectionTestCA(t, "another issuing CA", 3, now, &root)
	issuerFile := writeFile(t, protectedFixtureDir(t), "projection-client.ca.crt", issuer.pem, 0440)
	roots, err := loadOpenBaoProjectionIssuer(issuerFile)
	if err != nil {
		t.Fatal(err)
	}
	roleName := "iori-projection-proof-metadata"
	key := newProjectionTestKey(t)
	privateFile := writeFile(t, protectedFixtureDir(t), "tls.key", signingKeyPEM(t, key), 0400)
	leaf, _ := issuer.issue(t, projectionTestLeaf(roleName, 4, now), key, root.pem)
	for _, tc := range []struct {
		name   string
		mutate func(*x509.Certificate)
		issuer *projectionTestCA
		key    ed25519.PrivateKey
	}{
		{name: "incorrect common name", mutate: func(c *x509.Certificate) { c.Subject.CommonName = "other-role" }},
		{name: "server-only usage", mutate: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }},
		{name: "missing signature usage", mutate: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{name: "CA leaf", mutate: func(c *x509.Certificate) {
			c.BasicConstraintsValid, c.IsCA, c.KeyUsage = true, true, x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature
		}},
		{name: "expired", mutate: func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(-time.Hour), now.Add(-time.Minute) }},
		{name: "not yet valid", mutate: func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(time.Minute), now.Add(time.Hour) }},
		{name: "other issuer signed by same root", issuer: &other},
		{name: "different SPKI", key: newProjectionTestKey(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := projectionTestLeaf(roleName, 5, now)
			if tc.mutate != nil {
				tc.mutate(template)
			}
			ca := &issuer
			if tc.issuer != nil {
				ca = tc.issuer
			}
			candidateKey, keyFile := key, privateFile
			if tc.key != nil {
				candidateKey = tc.key
				keyFile = writeFile(t, protectedFixtureDir(t), "tls.key", signingKeyPEM(t, candidateKey), 0400)
			}
			_, certificate := ca.issue(t, template, candidateKey, root.pem)
			role := openBaoProjectionCertificateRole{Role: roleName, KeyFile: keyFile,
				CertificateFile:       writeFile(t, protectedFixtureDir(t), "tls.crt", certificate, 0440),
				certificateSPKISHA256: projectionSPKI(leaf)}
			if _, err := role.load(roots); err == nil {
				t.Fatal("accepted the wrong certificate for the installed OpenBao role")
			}
		})
	}
	_, certificate := issuer.issue(t, projectionTestLeaf(roleName, 6, now), key, root.pem)
	role := openBaoProjectionCertificateRole{Role: roleName,
		CertificateFile:       writeFile(t, protectedFixtureDir(t), "tls.crt", certificate, 0440),
		KeyFile:               writeFile(t, protectedFixtureDir(t), "tls.key", signingKeyPEM(t, other.key), 0400),
		certificateSPKISHA256: projectionSPKI(leaf)}
	if _, err := role.load(roots); err == nil {
		t.Fatal("accepted a mismatched leaf and private key")
	}
	for _, material := range [][]byte{bytes.Join([][]byte{issuer.pem, root.pem}, nil), certificate} {
		path := writeFile(t, protectedFixtureDir(t), "substituted-ca.crt", material, 0440)
		if _, err := loadOpenBaoProjectionIssuer(path); err == nil {
			t.Fatal("accepted a substituted CA file")
		}
	}
}

type projectionTestCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func (ca projectionTestCA) issue(t *testing.T, leaf *x509.Certificate, key ed25519.PrivateKey, root []byte) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	chain := bytes.Join([][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.pem, root}, nil)
	return cert, chain
}

func newProjectionTestCA(t *testing.T, name string, serial int64, now time.Time, parent *projectionTestCA) projectionTestCA {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	key := newProjectionTestKey(t)
	if parent == nil {
		parent = &projectionTestCA{cert: template, key: key}
	}
	cert, chain := parent.issue(t, template, key, nil)
	block, _ := pem.Decode(chain)
	return projectionTestCA{cert: cert, key: key, pem: pem.EncodeToMemory(block)}
}

func newProjectionTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func projectionTestLeaf(role string, serial int64, now time.Time) *x509.Certificate {
	return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: role},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
}

func projectionSPKI(certificate *x509.Certificate) string {
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(pin[:])
}
