// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestCNPGPublicAuthorityTrustsOnlyItsPostgresIssuer(t *testing.T) {
	if _, err := cnpgProfileForNamespace("prt-openbao"); err == nil {
		t.Fatal("admitted an unrelated namespace")
	}

	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	rootPEM := kindPKIPublicPEM(root)
	type trustPair struct {
		issuer, anchor, leaf *x509.Certificate
	}
	makePair := func(authority string, serial int64) trustPair {
		key := kindPKITestKey(t)
		name := "Iori Kind " + authority + " CA"
		issuer := kindPKITestCA(t, name, serial, 0, now, kindPKICATTL, key, root, rootKey)
		anchor := kindPKITestCA(t, name, serial+1, 0, now, kindSameKeyAnchorTTL, key, nil, key)
		return trustPair{issuer, anchor, cnpgNamedTestLeaf(t, issuer, key, now, serial+2, authority+"-replication")}
	}
	iori := makePair("iori-postgres", 10)
	kaname := makePair("kaname-postgres", 20)

	for _, pair := range []struct {
		authority string
		allowed   trustPair
		foreign   trustPair
	}{
		{"iori-postgres", iori, kaname},
		{"kaname-postgres", kaname, iori},
	} {
		t.Run(pair.authority, func(t *testing.T) {
			issuerPEM := kindPKIPublicPEM(pair.allowed.issuer)
			anchorPEM := string(trustManagerPEM(pair.allowed.anchor))
			verified, err := cnpgPublicAuthority([]byte(rootPEM), []byte(issuerPEM), []byte(anchorPEM), pair.authority, now)
			if err != nil || string(verified) != anchorPEM {
				t.Fatalf("unexpected PostgreSQL trust anchor result: %v", err)
			}
			for _, candidate := range []struct {
				root, issuer, anchor string
				at                   time.Time
			}{
				{rootPEM, kindPKIPublicPEM(pair.foreign.issuer), anchorPEM, now},
				{rootPEM, issuerPEM, anchorPEM + "\n", now},
				{rootPEM, issuerPEM, kindPKIPublicPEM(pair.foreign.anchor), now},
				{rootPEM, issuerPEM, issuerPEM, now},
				{rootPEM, issuerPEM, anchorPEM + rootPEM, now},
				{rootPEM, issuerPEM, anchorPEM, now.Add(kindSameKeyAnchorTTL)},
			} {
				if _, err := cnpgPublicAuthority([]byte(candidate.root), []byte(candidate.issuer), []byte(candidate.anchor), pair.authority, candidate.at); err == nil {
					t.Fatal("accepted an invalid PostgreSQL CA chain")
				}
			}

			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(verified) {
				t.Fatal("Go could not load the published PEM certificate")
			}
			intermediates := x509.NewCertPool()
			intermediates.AddCert(root)
			intermediates.AddCert(pair.allowed.issuer)
			intermediates.AddCert(pair.foreign.issuer)
			for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
				options := x509.VerifyOptions{
					Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage},
				}
				if _, err := pair.allowed.leaf.Verify(options); err != nil {
					t.Fatalf("Go refused the intended issuer: %v", err)
				}
				if _, err := pair.foreign.leaf.Verify(options); err == nil {
					t.Fatal("Go accepted a sibling issuer signed by the same root")
				}
			}

			t.Run("OpenSSL", func(t *testing.T) {
				openssl, err := exec.LookPath("openssl")
				if err != nil {
					t.Skip("OpenSSL executable unavailable")
				}
				dir := t.TempDir()
				files := map[string]string{
					"anchor.pem":   string(verified),
					"chain.pem":    issuerPEM + kindPKIPublicPEM(pair.foreign.issuer) + rootPEM,
					"intended.pem": kindPKIPublicPEM(pair.allowed.leaf),
					"foreign.pem":  kindPKIPublicPEM(pair.foreign.leaf),
				}
				for name, contents := range files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				for _, purpose := range []string{"sslclient", "sslserver"} {
					for _, leaf := range []string{"intended.pem", "foreign.pem"} {
						command := exec.CommandContext(t.Context(), openssl, "verify", "-purpose", purpose,
							"-CAfile", "anchor.pem", "-untrusted", "chain.pem", leaf)
						command.Dir = dir
						result, err := command.CombinedOutput()
						if leaf == "intended.pem" && err != nil {
							t.Fatalf("OpenSSL %s refused the intended issuer: %v\n%s", purpose, err, result)
						}
						if leaf == "foreign.pem" && (err == nil || !bytes.Contains(result, []byte("verification failed"))) {
							t.Fatalf("OpenSSL %s did not verify the sibling rejection: %v\n%s", purpose, err, result)
						}
					}
				}
			})
		})
	}
}

func cnpgTestLeaf(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, now time.Time, serial int64) *x509.Certificate {
	t.Helper()
	return cnpgNamedTestLeaf(t, issuer, key, now, serial, "streaming_replica")
}

func cnpgNamedTestLeaf(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, now time.Time, serial int64, commonName string) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &kindPKITestKey(t).PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
