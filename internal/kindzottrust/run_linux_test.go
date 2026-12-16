// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindzottrust

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	pem  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func makeCA(t *testing.T, now time.Time, parent *testCA, mutate func(*x509.Certificate)) testCA {
	t.Helper()
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: rootName},
		BasicConstraintsValid: true,
		IsCA:                  true,
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(364 * 24 * time.Hour),
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signingCert, signingKey := &tmpl, key
	if parent != nil {
		signingCert, signingKey = parent.cert, parent.key
		tmpl.SerialNumber = big.NewInt(2)
		tmpl.Subject.CommonName = issuerName
		tmpl.MaxPathLen, tmpl.MaxPathLenZero = 0, true
		tmpl.NotBefore = now.Add(-time.Hour)
		tmpl.NotAfter = now.Add(89 * 24 * time.Hour)
	}
	if mutate != nil {
		mutate(&tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, signingCert, &key.PublicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, key}
}

func TestVerifyTrustRejectsInvalidProjection(t *testing.T) {
	now := time.Now()
	root := makeCA(t, now, nil, nil)
	issuer := makeCA(t, now, &root, nil)
	otherRoot := makeCA(t, now, nil, nil)
	wrongSubject := makeCA(t, now, &root, func(cert *x509.Certificate) {
		cert.Subject.CommonName = "Iori Kind openbao-server CA"
	})
	wrongKeyUsage := makeCA(t, now, &root, func(cert *x509.Certificate) {
		cert.KeyUsage = x509.KeyUsageDigitalSignature
	})
	wrongPathLen := makeCA(t, now, &root, func(cert *x509.Certificate) {
		cert.MaxPathLen = 1
		cert.MaxPathLenZero = false
	})
	wrongRootName := makeCA(t, now, nil, func(cert *x509.Certificate) {
		cert.Subject.CommonName = "Other root"
	})
	pemWithHeaders := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: issuer.cert.Raw, Headers: map[string]string{"Other": "value"},
	})
	badSignature := bytes.Clone(issuer.cert.Raw)
	badSignature[len(badSignature)-1] ^= 1

	cases := []struct {
		name   string
		issuer []byte
		root   []byte
		now    time.Time
	}{
		{"missing root", issuer.pem, nil, now},
		{"bad root name", issuer.pem, wrongRootName.pem, now},
		{"wrong root", issuer.pem, otherRoot.pem, now},
		{"bad issuer name", wrongSubject.pem, root.pem, now},
		{"bad issuer usage", wrongKeyUsage.pem, root.pem, now},
		{"bad issuer path length", wrongPathLen.pem, root.pem, now},
		{"bad signature", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badSignature}), root.pem, now},
		{"key material", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture")}), root.pem, now},
		{"additional certificate", bytes.Join([][]byte{issuer.pem, root.pem}, nil), root.pem, now},
		{"additional root certificate", issuer.pem, bytes.Join([][]byte{root.pem, root.pem}, nil), now},
		{"leading garbage", append([]byte("garbage\n"), issuer.pem...), root.pem, now},
		{"malformed leading block", append([]byte("-----BEGIN CERTIFICATE-----\nbad PEM\n"), issuer.pem...), root.pem, now},
		{"trailing garbage", bytes.Join([][]byte{issuer.pem, []byte("garbage")}, nil), root.pem, now},
		{"PEM headers", pemWithHeaders, root.pem, now},
		{"expired issuer", issuer.pem, root.pem, now.Add(90 * 24 * time.Hour)},
		{"future issuer", issuer.pem, root.pem, now.Add(-90 * time.Minute)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if published, err := verifyTrust(tc.issuer, tc.root, tc.now); err == nil || published != nil {
				t.Fatalf("invalid projection was accepted")
			}
		})
	}
}

func TestSyncPublishesAndRotatesOnlyZotIssuer(t *testing.T) {
	now := time.Now()
	root := makeCA(t, now, nil, nil)
	first := makeCA(t, now, &root, nil)
	second := makeCA(t, now, &root, nil)
	trustPath, outputPath := t.TempDir(), makeOutputDir(t)
	output, err := openOutput(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	publishProjection(t, trustPath, first.pem, root.pem)
	if checkReady(trustPath, output, now) == nil {
		t.Fatal("ready with missing publication")
	}
	if err := syncOnce(trustPath, output, now); err != nil {
		t.Fatal(err)
	}
	if err := checkReady(trustPath, output, now); err != nil {
		t.Fatal(err)
	}
	initial, err := output.Stat(issuerFile)
	if err != nil || initial.Mode().Perm() != outputMode {
		t.Fatalf("invalid output: %v, %v", initial, err)
	}
	if err := syncOnce(trustPath, output, now); err != nil {
		t.Fatal(err)
	}
	unchanged, err := output.Stat(issuerFile)
	if err != nil || !os.SameFile(initial, unchanged) {
		t.Fatalf("unchanged projection replaced the original inode: %v", err)
	}

	previous, err := output.Open(issuerFile)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	writeFile(t, filepath.Join(trustPath, issuerFile), second.pem)
	if checkReady(trustPath, output, now) == nil {
		t.Fatal("ready with superseded publication")
	}
	if err := syncOnce(trustPath, output, now); err != nil {
		t.Fatal(err)
	}
	openFileContents, err := io.ReadAll(previous)
	if err != nil || !bytes.Equal(first.pem, openFileContents) {
		t.Fatalf("rotation changed already open file: %v", err)
	}
	if err := checkReady(trustPath, output, now); err != nil {
		t.Fatal(err)
	}

	writeFile(t, filepath.Join(trustPath, rootFile), []byte("bad input"))
	if err := syncOnce(trustPath, output, now); err == nil {
		t.Fatal("invalid input was accepted")
	}
	if checkReady(trustPath, output, now) == nil {
		t.Fatal("ready with an invalid projected root")
	}
	read, err := output.ReadFile(issuerFile)
	if err != nil || !bytes.Equal(read, second.pem) {
		t.Fatalf("invalid input changed valid publication: %v", err)
	}
	entries, err := os.ReadDir(outputPath)
	if err != nil || len(entries) != 1 || entries[0].Name() != issuerFile {
		t.Fatalf("expected only the Zot intermediate in the output: %v, %v", entries, err)
	}
}

func TestSyncLoopWaitsForProjectedFiles(t *testing.T) {
	now := time.Now()
	root := makeCA(t, now, nil, nil)
	issuer := makeCA(t, now, &root, nil)
	trustPath := filepath.Join(t.TempDir(), "trust")
	output, err := openOutput(makeOutputDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		syncLoop(ctx, trustPath, output, time.Millisecond)
	}()
	defer func() {
		cancel()
		<-done
	}()
	if _, err := output.Lstat(issuerFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected file before inputs exist: %v", err)
	}
	generation := filepath.Join(trustPath, "..generation")
	if err := os.MkdirAll(generation, 0o700); err != nil {
		t.Fatal(err)
	}
	publishProjection(t, generation, issuer.pem, root.pem)
	for _, file := range []string{issuerFile, rootFile} {
		if err := os.Symlink(filepath.Join("..data", file), filepath.Join(trustPath, file)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("..generation", filepath.Join(trustPath, "..data")); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if checkReady(trustPath, output, time.Now()) == nil {
			return
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("valid projection never became ready")
		}
	}
}

func TestPublicationDoesNotFollowOutputSymlink(t *testing.T) {
	now := time.Now()
	root := makeCA(t, now, nil, nil)
	issuer := makeCA(t, now, &root, nil)
	trustPath, outputPath := t.TempDir(), makeOutputDir(t)
	publishProjection(t, trustPath, issuer.pem, root.pem)
	unrelated := filepath.Join(t.TempDir(), "other")
	writeFile(t, unrelated, issuer.pem)
	if err := os.Symlink(unrelated, filepath.Join(outputPath, issuerFile)); err != nil {
		t.Fatal(err)
	}
	output, err := openOutput(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if checkReady(trustPath, output, now) == nil {
		t.Fatal("output accepted a symlink")
	}
	if err := syncOnce(trustPath, output, now); err != nil {
		t.Fatal(err)
	}
	if err := checkReady(trustPath, output, now); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(unrelated)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target changed: %v, %v", info, err)
	}
}

func makeOutputDir(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "node-output")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func publishProjection(t *testing.T, trustPath string, issuer, root []byte) {
	t.Helper()
	writeFile(t, filepath.Join(trustPath, issuerFile), issuer)
	writeFile(t, filepath.Join(trustPath, rootFile), root)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
