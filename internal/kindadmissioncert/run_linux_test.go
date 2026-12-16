// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindadmissioncert

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, now time.Time, issuer *testCA) testCA {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	parent, signingKey := template, key
	if issuer != nil {
		template.SerialNumber, template.Subject.CommonName = big.NewInt(2), "test intermediate"
		parent, signingKey = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca testCA) issue(t *testing.T, now time.Time, serial int64, edit func(*x509.Certificate)) certificatePair {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := url.Parse(admissionClientURI)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{identity},
	}
	if edit != nil {
		edit(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return certificatePair{
		cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
	}
}

func TestAdmissionClientCertificateValidation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	root := newTestCA(t, now, nil)
	intermediate := newTestCA(t, now, &root)
	valid := intermediate.issue(t, now, 10, nil)
	chain := append(bytes.Clone(valid.cert), intermediate.pem...)
	if err := (certificatePair{cert: chain, key: valid.key}).validate(root.pem, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*x509.Certificate)
	}{
		{"expired", func(leaf *x509.Certificate) {
			leaf.NotBefore, leaf.NotAfter = now.Add(-2*time.Minute), now.Add(-time.Minute)
		}},
		{"not yet valid", func(leaf *x509.Certificate) {
			leaf.NotBefore, leaf.NotAfter = now.Add(time.Minute), now.Add(2*time.Minute)
		}},
		{"wrong EKU", func(leaf *x509.Certificate) { leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }},
		{"missing EKU", func(leaf *x509.Certificate) { leaf.ExtKeyUsage = nil }},
		{"wrong URI", func(leaf *x509.Certificate) { leaf.URIs[0].Path = "/different" }},
		{"extra URI", func(leaf *x509.Certificate) { leaf.URIs = append(leaf.URIs, leaf.URIs[0]) }},
		{"extra DNS", func(leaf *x509.Certificate) { leaf.DNSNames = []string{"other.example"} }},
		{"extra unknown SAN", func(leaf *x509.Certificate) {
			raw, err := asn1.Marshal([]asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(admissionClientURI)},
				{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3, 4}},
			})
			if err != nil {
				t.Fatal(err)
			}
			leaf.ExtraExtensions = []pkix.Extension{{Id: admissionSAN, Value: raw}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := intermediate.issue(t, now, 11, tc.edit)
			pair.cert = append(pair.cert, intermediate.pem...)
			if err := pair.validate(root.pem, now); err == nil {
				t.Fatal("invalid admission client certificate was accepted")
			}
		})
	}
	wrongCA := newTestCA(t, now, nil)
	wrongKey := intermediate.issue(t, now, 12, nil).key
	for _, tc := range []struct {
		name  string
		pair  certificatePair
		trust []byte
	}{
		{"missing intermediate", valid, root.pem},
		{"wrong trust", certificatePair{cert: chain, key: valid.key}, wrongCA.pem},
		{"wrong key", certificatePair{cert: chain, key: wrongKey}, root.pem},
		{"second key", certificatePair{cert: chain, key: append(bytes.Clone(valid.key), wrongKey...)}, root.pem},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.pair.validate(tc.trust, now); err == nil || strings.Contains(err.Error(), "PRIVATE KEY-----") {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}

func testRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func writeProjection(t *testing.T, root *os.Root, generation string, files map[string][]byte) {
	t.Helper()
	if err := root.Mkdir(generation, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range files {
		if err := root.WriteFile(generation+"/"+name, raw, 0o440); err != nil {
			t.Fatal(err)
		}
		if _, err := root.Lstat(name); os.IsNotExist(err) {
			if err := root.Symlink("..data/"+name, name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := root.Symlink(generation, "..next"); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("..next", "..data"); err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionClientSyncRotationAndReadiness(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca := newTestCA(t, now, nil)
	issued, trust, output := testRoot(t), testRoot(t), testRoot(t)
	writeProjection(t, trust, "..ca", map[string][]byte{trustFile: ca.pem})
	if err := checkReady(output, trust, now); err == nil {
		t.Fatal("empty output reported ready")
	}
	foreign := "version-" + strings.Repeat("a", 32)
	if err := output.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := output.WriteFile(foreign+"/unrelated", []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := ca.issue(t, now, 20, nil)
	writeProjection(t, issued, "..first", map[string][]byte{certFile: first.cert, keyFile: first.key})
	if err := syncOnce(issued, trust, output, now); err != nil {
		t.Fatal(err)
	}
	firstName, err := output.Readlink("current")
	if err != nil || !generationName.MatchString(firstName) {
		t.Fatalf("unexpected publication link: %q %v", firstName, err)
	}
	info, err := output.Stat("current")
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("invalid published directory: %v %v", info, err)
	}
	info, err = output.Stat("current/" + keyFile)
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("invalid key permissions: %v %v", info, err)
	}
	if err := checkReady(output, trust, now); err != nil {
		t.Fatal(err)
	}
	if err := syncOnce(issued, trust, output, now); err != nil {
		t.Fatal(err)
	}
	if name, _ := output.Readlink("current"); name != firstName {
		t.Fatal("unchanged input created another version")
	}
	second := ca.issue(t, now, 21, nil)
	writeProjection(t, issued, "..mismatch", map[string][]byte{certFile: second.cert, keyFile: first.key})
	if err := syncOnce(issued, trust, output, now); err == nil {
		t.Fatal("mismatched rotation was accepted")
	}
	if name, _ := output.Readlink("current"); name != firstName || checkReady(output, trust, now) != nil {
		t.Fatal("bad input damaged the previous working pair")
	}
	writeProjection(t, issued, "..second", map[string][]byte{certFile: second.cert, keyFile: second.key})
	if err := syncOnce(issued, trust, output, now); err != nil {
		t.Fatal(err)
	}
	secondName, err := output.Readlink("current")
	if err != nil || secondName == firstName || checkReady(output, trust, now) != nil {
		t.Fatal("valid replacement did not publish a ready pair")
	}
	firstPair, err := readGeneration(output, firstName)
	if err != nil || !bytes.Equal(firstPair.key, first.key) {
		t.Fatal("previous generation was removed before the next rotation")
	}
	third := ca.issue(t, now, 22, nil)
	writeProjection(t, issued, "..third", map[string][]byte{certFile: third.cert, keyFile: third.key})
	if err := syncOnce(issued, trust, output, now); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Lstat(firstName); !os.IsNotExist(err) {
		t.Fatalf("obsolete owned generation remains: %v", err)
	}
	for _, path := range []string{secondName, foreign + "/unrelated"} {
		if _, err := output.Stat(path); err != nil {
			t.Fatalf("removed a protected path: %v", err)
		}
	}
	if err := checkReady(output, trust, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired published certificate reported ready")
	}
}

func TestAdmissionClientSyncLoopRecoversFromBadInput(t *testing.T) {
	issued, trust, output := testRoot(t), testRoot(t), testRoot(t)
	now := time.Now()
	ca := newTestCA(t, now, nil)
	writeProjection(t, trust, "..ca", map[string][]byte{trustFile: ca.pem})
	writeProjection(t, issued, "..bad", map[string][]byte{certFile: []byte("invalid"), keyFile: []byte("invalid")})
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer func() { cancel(); <-done }()
	go func() {
		defer close(done)
		syncLoop(ctx, issued, trust, output, 5*time.Millisecond)
	}()
	first := ca.issue(t, now, 30, nil)
	writeProjection(t, issued, "..good", map[string][]byte{certFile: first.cert, keyFile: first.key})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if checkReady(output, trust, now) == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("sync did not recover when a valid projection arrived")
}

func TestAdmissionClientOutputBoundaries(t *testing.T) {
	output := testRoot(t)
	guard, err := lockOutput(output)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	if second, err := lockOutput(output); err == nil {
		second.Close()
		t.Fatal("second publisher obtained the lock")
	}
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if root, err := openOutput(link); err == nil {
		root.Close()
		t.Fatal("followed a symlink output directory")
	}
	if err := output.Symlink(outside, "current"); err != nil {
		t.Fatal(err)
	}
	if _, err := currentGeneration(output); err == nil {
		t.Fatal("accepted a current link outside the output root")
	}
}
