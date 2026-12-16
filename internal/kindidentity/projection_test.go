// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fixtureIssuer struct {
	dir string
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
	now time.Time
}

func saveTestPEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
}
func testSigningAuthority(t *testing.T, cn string) fixtureIssuer {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	saveTestPEM(t, filepath.Join(dir, cn+".crt"), "CERTIFICATE", der)
	return fixtureIssuer{dir, ca, key, now}
}

func (f fixtureIssuer) issue(t *testing.T, role string, key ed25519.PrivateKey, serial int64) {
	t.Helper()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: role}, NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, f.ca, key.Public(), f.key)
	if err != nil {
		t.Fatal(err)
	}
	saveTestPEM(t, filepath.Join(f.dir, role+".crt"), "CERTIFICATE", der)
	pkcs, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	saveTestPEM(t, filepath.Join(f.dir, role+".key"), "PRIVATE KEY", pkcs)
}

func TestRenewalPreservesProjectionWithoutSharingKeys(t *testing.T) {
	spec, err := projectionFor("prt-iori")
	if err != nil {
		t.Fatal(err)
	}
	spec.pins = nil
	f := testSigningAuthority(t, spec.issuer)
	cfg := ProjectionConfig{Namespace: "prt-iori"}
	serial := int64(2)
	for role := range spec.keys {
		serial++
		f.issue(t, role, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(serial)}, 32)), serial)
	}
	for _, role := range spec.signers {
		serial++
		f.issue(t, role, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(serial)}, 32)), serial)
	}
	before, err := projectionFiles(cfg, spec, f.dir, f.now)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, filename := range spec.keys {
		raw := before[spec.secret][filename]
		if len(raw) != 32 || seen[string(raw)] {
			t.Fatal("missing or shared symmetric key")
		}
		seen[string(raw)] = true
	}
	for _, role := range spec.signers {
		material := before["iori-kind-"+role+"-seed"]
		if len(material) != 2 || len(material["seed"]) != 32 || seen[string(material["seed"])] {
			t.Fatal("invalid signer projection")
		}
		pub := ed25519.NewKeyFromSeed(material["seed"]).Public().(ed25519.PublicKey)
		if base64.RawURLEncoding.EncodeToString(pub) != string(material["public"]) {
			t.Fatal("signer public key does not match")
		}
		seen[string(material["seed"])] = true
	}
	key, err := issuedKey(f.dir, "cli-session", f.ca, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.issue(t, "cli-session", key, 999)
	after, err := projectionFiles(cfg, spec, f.dir, f.now)
	if err != nil {
		t.Fatal(err)
	}
	filename := spec.keys["cli-session"]
	if !bytes.Equal(before[spec.secret][filename], after[spec.secret][filename]) || bytes.Equal(key.Seed(), after[spec.secret][filename]) {
		t.Fatal("renewal changed the key or did not use domain-separated derivation")
	}
	f.issue(t, "cursors", key, 1000)
	if _, err := projectionFiles(cfg, spec, f.dir, f.now); err == nil {
		t.Fatal("accepted shared certificate key")
	}
	if _, err := projectionFiles(cfg, spec, f.dir, f.now.Add(48*time.Hour)); err == nil {
		t.Fatal("accepted expired input")
	}
}

func TestProjectionRejectsForeignIssuerOrIncorrectKey(t *testing.T) {
	spec, _ := projectionFor("prt-envoy")
	f := testSigningAuthority(t, spec.issuer)
	other := testSigningAuthority(t, spec.issuer)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32))
	f.issue(t, "envoy-oidc", key, 2)
	if _, err := issuedKey(f.dir, "envoy-oidc", other.ca, f.now); err == nil {
		t.Fatal("accepted a foreign CA with the correct name")
	}
	pkcs, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{92}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	saveTestPEM(t, filepath.Join(f.dir, "envoy-oidc.key"), "PRIVATE KEY", pkcs)
	if _, err := issuedKey(f.dir, "envoy-oidc", f.ca, f.now); err == nil {
		t.Fatal("accepted mismatched private key")
	}
	if _, err := projectionFor("default"); err == nil {
		t.Fatal("accepted foreign namespace")
	}
	if profile, err := projectionFor("prt-openbao"); err != nil || profile.secret != "" || len(profile.keys) != 0 {
		t.Fatal("OpenBao must not have a static seal projection")
	}
}
