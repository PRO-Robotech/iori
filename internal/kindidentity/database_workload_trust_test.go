// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
)

func testDatabaseWorkloadServerTrust(t *testing.T, role kindPKIRole, spec, ca, root *x509.Certificate, issue func(*x509.Certificate) string) {
	t.Helper()
	parse := func(spec *x509.Certificate) *x509.Certificate {
		block, _ := pem.Decode([]byte(issue(spec)))
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	leaf := parse(spec)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	host, issuerPEM, rootPEM := role.dns[0], kindPKIPublicPEM(ca), kindPKIPublicPEM(root)
	for _, bad := range [][5]string{
		{"iori-proxy-server", host, role.uri, issuerPEM, rootPEM},
		{role.name, "other.example", role.uri, issuerPEM, rootPEM},
		{role.name, host, "spiffe://iori-kind.local/other", issuerPEM, rootPEM},
		{role.name, host, role.uri, rootPEM, rootPEM},
		{role.name, host, role.uri, issuerPEM, issuerPEM},
	} {
		if _, err := DatabaseWorkloadServerTrust(bad[0], bad[1], bad[2], pin, bad[3], bad[4]); err == nil {
			t.Fatalf("accepted substituted %s enrollment", role.name)
		}
	}
	verify := func(c *x509.Certificate, key [sha256.Size]byte) error {
		pool, err := DatabaseWorkloadServerTrust(role.name, host, role.uri, key, issuerPEM, rootPEM)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Verify(x509.VerifyOptions{Roots: pool.Clone(), DNSName: host})
		return err
	}
	if err := verify(leaf, pin); err != nil {
		t.Fatalf("rejected serving identity %s: %v", role.name, err)
	}
	renewed := *spec
	renewed.SerialNumber = big.NewInt(104)
	if err := verify(parse(&renewed), pin); err != nil {
		t.Fatalf("rejected renewal of %s: %v", role.name, err)
	}
	renewed.DNSNames = []string{host, "additional.example"}
	if verify(parse(&renewed), pin) == nil {
		t.Fatalf("accepted expanded names for %s", role.name)
	}
	pin[0] ^= 1
	if verify(leaf, pin) == nil {
		t.Fatalf("accepted another key for %s", role.name)
	}
}
