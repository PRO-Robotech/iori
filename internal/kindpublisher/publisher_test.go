// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestCarrierPublisherValidatesCertManagerSigningIdentity(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: credential})
	for _, tc := range []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"cert-manager signing certificate", nil},
		{"wrong signer name", func(c *x509.Certificate) { c.Subject.CommonName = "foreign" }},
		{"TLS usage instead of code signing", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }},
		{"expired cert-manager keypair", func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: signerName},
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
			if tc.change != nil {
				tc.change(template)
			}
			certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})
			public, err := publicSigner(private, encoded, now)
			if tc.change != nil {
				if err == nil {
					t.Fatal("an unauthorized signer was accepted")
				}
				return
			}
			block, remainder := pem.Decode(public)
			if err != nil || block == nil || block.Type != "PUBLIC KEY" || len(remainder) != 0 {
				t.Fatal("the approved PKCS#8 keypair did not produce exactly one public key")
			}
			decoded, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil || !key.PublicKey.Equal(decoded) {
				t.Fatal("the published SPKI does not match the cert-manager key")
			}
		})
	}
}

func TestCarrierReceiptRequiresScopedDigestAndKeyOnlyBundle(t *testing.T) {
	cfg := Config{Version: 1, Action: "publish", APIServiceIP: "10.96.0.1",
		Source: "bootstrap.fixture.test:5055/iori/iori-launch-init@sha256:" + strings.Repeat("a", 64)}
	expected, err := cfg.subject()
	if err != nil {
		t.Fatal(err)
	}
	statement := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"` + signatureType +
		`","subject":[{"digest":{"sha256":"` + strings.TrimPrefix(expected.digest, "sha256:") + `"}}]}`
	bundle := `{"mediaType":"` + bundleMedia + `","verificationMaterial":{"publicKey":{"hint":"kid"},"tlogEntries":[]},` +
		`"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"U0lH"}],` +
		`"payload":"` + base64.StdEncoding.EncodeToString([]byte(statement)) + `"}}`
	tools := tooling{publicKey: []byte("fixture-public-key")}
	receipt := func() map[string]string {
		return map[string]string{imageField: expected.image, publicKeyField: string(tools.publicKey),
			keyDigestField: hashBytes(tools.publicKey), bundleField: bundle}
	}
	if !tools.matchesReceipt(expected, receipt()) {
		t.Fatal("expected receipt failed")
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]string)
	}{
		{"foreign image", func(items map[string]string) { items[imageField] = cfg.Source }},
		{"foreign signer", func(items map[string]string) { items[publicKeyField] = "foreign" }},
		{"extra receipt field", func(items map[string]string) { items["extra"] = "foreign" }},
		{"external transparency log", func(items map[string]string) {
			items[bundleField] = strings.Replace(bundle, `"tlogEntries":[]`, `"tlogEntries":[{}]`, 1)
		}},
		{"foreign bundle digest", func(items map[string]string) {
			other := strings.Replace(statement, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)
			items[bundleField] = strings.Replace(bundle, base64.StdEncoding.EncodeToString([]byte(statement)),
				base64.StdEncoding.EncodeToString([]byte(other)), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := receipt()
			tc.change(data)
			if tools.matchesReceipt(expected, data) {
				t.Fatal("the incorrect carrier receipt was accepted")
			}
		})
	}
	reply, err := json.Marshal([]any{map[string]any{"critical": map[string]any{
		"type": signatureType, "identity": map[string]string{"docker-reference": expected.image},
		"image": map[string]string{"docker-manifest-digest": expected.digest},
	}}})
	if err != nil || !matchesRegistrySignature(reply, expected) {
		t.Fatal("an exact destination signature was rejected")
	}
	if matchesRegistrySignature([]byte(strings.ReplaceAll(string(reply), expected.image, cfg.Source)), expected) {
		t.Fatal("an upstream signature over a different registry identity was accepted")
	}
}
