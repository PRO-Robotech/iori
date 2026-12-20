// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package envwithdrawal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
)

func TestInstalledAuthorityRequiresExactPeerRoleAndClient(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	issuerTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture-signing-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	issuer, issuerKey := withdrawalCertificate(t, issuerTemplate, nil, nil)
	makeLeaf := func(role string, serial int64) (*x509.Certificate, ed25519.PrivateKey) {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: role},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
		return withdrawalCertificate(t, template, issuer, issuerKey)
	}
	local, localKey := makeLeaf(permitSignerRole, 2)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(localKey)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string][]byte{
		"/issuer": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}),
		"/cert":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: local.Raw}),
		"/key":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
	const client = "oic-00000000000000001"
	profile, err := NewInstalledAuthority("/cert", "/key", "/issuer", client, func(path string, secret bool) ([]byte, error) {
		if data, ok := paths[path]; ok && secret == (path == "/key") {
			return bytes.Clone(data), nil
		}
		return nil, os.ErrNotExist
	})
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Installation: "installation", ID: ids.NewID("ior"), Account: ids.NewID("acc"), Project: ids.NewID("prj"),
		Application: "iap-00000000000000001", Environment: "ien-00000000000000001", Subject: "user:" + ids.NewID("usr"),
		Revision: 9007199254740993, Generation: 1, RegisteredAt: now.Add(-time.Minute)}
	permit, err := profile.SignPermit(target, now)
	claim, wire, decoded := decode(Intent, permit, now)
	if err != nil || !decoded || claim.Target != target || claim.RegistrationClient != client ||
		claim.Certificate != base64.RawURLEncoding.EncodeToString(local.Raw) || !validSignature(localKey.Public().(ed25519.PublicKey), wire) {
		t.Fatalf("installed Iori did not bind its exact enrollment to the permit: %v", err)
	}
	receipt, receiptKey := makeLeaf(receiptSignerRole, 3)
	for _, tc := range []struct {
		name, client string
		cert         *x509.Certificate
		key          ed25519.PrivateKey
		valid        bool
	}{
		{"receipt", client, receipt, receiptKey, true},
		{"unrelated OAuth client", "oic-00000000000000002", receipt, receiptKey, false},
		{"opposite certificate role", client, local, localKey, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof, err := sign(tc.key, Receipt, target, now, now, base64.RawURLEncoding.EncodeToString(tc.cert.Raw), tc.client)
			if err != nil {
				t.Fatal(err)
			}
			result, err := profile.VerifyReceipt(proof, now)
			if tc.valid {
				if err != nil || result.Target != target || !result.WithdrawnAt.Equal(now) {
					t.Fatalf("valid receipt was not verified: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid installed receipt was accepted")
			}
		})
	}
}

func withdrawalCertificate(t *testing.T, template, issuer *x509.Certificate, signer ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if issuer == nil {
		issuer, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}
