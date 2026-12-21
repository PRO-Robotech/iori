//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestDatabaseReferencePinnedLeafRejectsAlternateLeafAndBundle(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	pinned := effectTestCertificate(t, dir, ca, key, "openbao", "spiffe://db.example/openbao", x509.ExtKeyUsageServerAuth, 2)
	substitute := effectTestCertificate(t, dir, ca, key, "substitute", "spiffe://db.example/openbao", x509.ExtKeyUsageServerAuth, 3)
	leaf := scopedOwnerTestLeaf(t, pinned)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	installed, err := databaseReferencePinnedLeaf(pinned.CertificateFile, pin)
	if err != nil || !installed.Equal(leaf) {
		t.Fatalf("could not load the exact non-CA serving leaf: %v", err)
	}
	if _, err := databaseReferencePinnedLeaf(substitute.CertificateFile, pin); err == nil {
		t.Fatal("a replacement serving leaf loaded with the original SPKI")
	}
	raw, err := os.ReadFile(pinned.CertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.crt")
	if err := os.WriteFile(bundle, append(raw, raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseReferencePinnedLeaf(bundle, pin); err == nil {
		t.Fatal("an extra anchor was accepted in the serving leaf file")
	}
}
