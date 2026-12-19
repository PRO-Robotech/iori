// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestCarrierPublisherUsesOnlyThePinnedLocalLayout(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name  string
		field string
		want  bool
	}{
		{name: "release digest", field: `"carrierDigest":"` + digest + `"`, want: true},
		{name: "remote source", field: `"source":"bootstrap.fixture.test:5055/iori/iori-launch-init@` + digest + `"`},
		{name: "local path override", field: `"source":"oci:/tmp/other:iori-launch-init"`},
		{name: "upper-case digest", field: `"carrierDigest":"sha256:` + strings.Repeat("A", 64) + `"`},
		{name: "malformed digest", field: `"carrierDigest":"` + digest + `/../"`},
		{name: "missing digest", field: `"carrierDigest":""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dec := json.NewDecoder(strings.NewReader(`{"version":1,"action":"publish","apiServiceIp":"10.96.0.1",` + tc.field + `}`))
			dec.DisallowUnknownFields()
			var cfg Config
			err := dec.Decode(&cfg)
			if err == nil && dec.Decode(new(any)) != io.EOF {
				t.Fatal("configuration test input contains trailing JSON")
			}
			var expected subject
			if err == nil {
				expected, err = cfg.subject()
			}
			if (err == nil) != tc.want {
				t.Fatalf("want accepted=%t, got %v", tc.want, err)
			}
			if tc.want && (expected.image != destinationRepo+"@"+digest || expected.destinationTag != destinationRepo+":carrier-"+strings.Repeat("a", 64)) {
				t.Fatalf("unexpected publication subject %+v", expected)
			}
		})
	}
}

func TestPublisherValidatesLocalImageBeforeLookingForAnExistingReceipt(t *testing.T) {
	cfg := Config{Version: 1, Action: "publish", APIServiceIP: "10.96.0.1", CarrierDigest: "sha256:" + strings.Repeat("0", 64)}
	if err := Run(t.Context(), cfg); !errors.Is(err, errCarrierInput) {
		t.Fatalf("expected invalid input before any interaction with Kubernetes, got %v", err)
	}
}

func TestCarrierPublisherBinaryConfigForbidsDigest(t *testing.T) {
	const config = `{"version":1,"action":"install-binary"`
	for _, field := range []string{`""`, `null`, `"sha256:` + strings.Repeat("a", 64) + `"`} {
		var cfg Config
		if err := json.Unmarshal([]byte(config+`,"carrierDigest":`+field+`}`), &cfg); err == nil {
			t.Fatalf("install-binary accepted carrierDigest=%s", field)
		}
	}
	var cfg Config
	if err := json.Unmarshal([]byte(config+`}`), &cfg); err != nil || cfg.Action != "install-binary" {
		t.Fatalf("install-binary without a digest did not decode: %v", err)
	}
}

func TestCarrierSkopeoUsesExactLocalOCIPolicy(t *testing.T) {
	const manifest = `{"schemaVersion":2}`
	for _, tc := range []struct {
		name, inspected string
	}{
		{"pinned manifest", manifest},
		{"different manifest", `{"schemaVersion":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tools := tooling{dir: dir, skopeo: dir + "/skopeo", env: []string{"PATH=/usr/bin:/bin"}}
			for name, raw := range map[string]string{
				"manifest": tc.inspected,
				"skopeo": `#!/bin/sh
printf '%s\n' "$*" >> trace
case "$1" in
  inspect) cat manifest;;
  --tmpdir) exit 0;;
  *) exit 1;;
esac
`,
			} {
				if err := os.WriteFile(tools.path(name), []byte(raw), 0700); err != nil {
					t.Fatal(err)
				}
			}
			expected, err := (Config{CarrierDigest: "sha256:" + hashBytes([]byte(manifest)), APIServiceIP: "10.96.0.1"}).subject()
			if err != nil {
				t.Fatal(err)
			}
			err = tools.copyCarrier(t.Context(), expected)
			wantCopy := tc.inspected == manifest
			if (err == nil) != wantCopy {
				t.Fatalf("want copied=%t, got %v", wantCopy, err)
			}
			trace, err := os.ReadFile(tools.path("trace"))
			if err != nil {
				t.Fatal(err)
			}
			steps := strings.Split(strings.TrimSpace(string(trace)), "\n")
			if steps[0] != "inspect --raw oci:/inputs/carrier:iori-launch-init" {
				t.Fatalf("unexpected Skopeo inspect command: %s", steps[0])
			}
			if !wantCopy {
				if len(steps) != 1 {
					t.Fatal("Skopeo copy ran after a manifest mismatch")
				}
				return
			}
			if len(steps) != 2 || !strings.Contains(steps[1], "copy --preserve-digests --dest-tls-verify=true "+
				"--dest-cert-dir /inputs/zot --dest-authfile "+tools.path("docker/config.json")) ||
				!strings.HasSuffix(steps[1], " oci:/inputs/carrier:iori-launch-init docker://"+expected.destinationTag) {
				t.Fatalf("unexpected Skopeo copy command: %v", steps)
			}
			policy, err := os.ReadFile(tools.path("copy-policy.json"))
			if err != nil {
				t.Fatal(err)
			}
			if string(policy) != `{"default":[{"type":"reject"}],"transports":{"oci":{"/inputs/carrier":[{"type":"insecureAcceptAnything"}]}}}` {
				t.Fatalf("unexpected carrier copy policy: %s", policy)
			}
		})
	}
}

func TestPublishersValidateSeparateCertManagerSigningIdentities(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	issue := func(t *testing.T, template, issuer *x509.Certificate, key, signingKey *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
		t.Helper()
		raw, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signingKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	}
	rootKey, issuerKey, foreignKey, key := newKey(), newKey(), newKey(), newKey()
	rootSpec := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Iori Kind Root CA"},
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(364 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
	}
	root, rootPEM := issue(t, rootSpec, rootSpec, rootKey, rootKey)
	issuerSpec := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Iori Kind image-signing CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(89 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	issuer, issuerPEM := issue(t, issuerSpec, root, issuerKey, rootKey)
	foreignSpec := *issuerSpec
	foreignSpec.SerialNumber = big.NewInt(3)
	foreignSpec.Subject.CommonName = "Iori Kind zot-server CA"
	foreign, foreignPEM := issue(t, &foreignSpec, root, foreignKey, rootKey)
	credential, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: credential})
	for _, tc := range []struct {
		name       string
		change     func(*x509.Certificate)
		issuer     *x509.Certificate
		signingKey *ecdsa.PrivateKey
		certChain  []byte
		verify     certificateVerifier
		allowed    bool
	}{
		{name: "OpenBao-issued leaf", issuer: issuer, signingKey: issuerKey, allowed: true},
		{name: "cert-manager chain with intermediate", issuer: issuer, signingKey: issuerKey, certChain: issuerPEM, allowed: true},
		{name: "cert-manager full chain", issuer: issuer, signingKey: issuerKey, certChain: append(bytes.Clone(issuerPEM), rootPEM...), allowed: true},
		{name: "wrong signer name", issuer: issuer, signingKey: issuerKey, change: func(c *x509.Certificate) { c.Subject.CommonName = "foreign" }},
		{name: "extra SAN", issuer: issuer, signingKey: issuerKey, change: func(c *x509.Certificate) { c.DNSNames = []string{"example.test"} }},
		{name: "code signing with TLS usage", issuer: issuer, signingKey: issuerKey, change: func(c *x509.Certificate) {
			c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}},
		{name: "expired cert-manager keypair", issuer: issuer, signingKey: issuerKey, change: func(c *x509.Certificate) {
			c.NotAfter = now.Add(-time.Second)
		}},
		{name: "foreign issuing CA under the same Kind root", issuer: foreign, signingKey: foreignKey, certChain: foreignPEM},
		{name: "wrong intermediate appended to valid leaf", issuer: issuer, signingKey: issuerKey, certChain: foreignPEM},
		{name: "self-signed leaf", signingKey: key},
		{name: "approved application signer", issuer: issuer, signingKey: issuerKey, certChain: issuerPEM,
			change: func(c *x509.Certificate) { c.Subject.CommonName = "iori-application-publisher-signer" },
			verify: kindidentity.VerifyApplicationPublisherCertificate, allowed: true},
		{name: "application signer cannot publish carrier", issuer: issuer, signingKey: issuerKey,
			change: func(c *x509.Certificate) { c.Subject.CommonName = "iori-application-publisher-signer" }},
		{name: "carrier signer cannot publish applications", issuer: issuer, signingKey: issuerKey,
			verify: kindidentity.VerifyApplicationPublisherCertificate},
		{name: "application signer from a foreign intermediate", issuer: foreign, signingKey: foreignKey,
			change: func(c *x509.Certificate) { c.Subject.CommonName = "iori-application-publisher-signer" },
			verify: kindidentity.VerifyApplicationPublisherCertificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "iori-launch-publisher-signer"},
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
			if tc.change != nil {
				tc.change(template)
			}
			parent := tc.issuer
			if parent == nil {
				parent = template
			}
			_, encoded := issue(t, template, parent, key, tc.signingKey)
			verify := tc.verify
			if verify == nil {
				verify = kindidentity.VerifyLaunchPublisherCertificate
			}
			public, err := publicSigner(private, append(encoded, tc.certChain...), issuerPEM, rootPEM, now, verify)
			if !tc.allowed {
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
	foreign := "bootstrap.fixture.test:5055/iori/iori-launch-init@sha256:" + strings.Repeat("a", 64)
	cfg := Config{Version: 1, Action: "publish", APIServiceIP: "10.96.0.1",
		CarrierDigest: "sha256:" + strings.Repeat("a", 64)}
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
		{"foreign image", func(items map[string]string) { items[imageField] = foreign }},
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
	if matchesRegistrySignature([]byte(strings.ReplaceAll(string(reply), expected.image, foreign)), expected) {
		t.Fatal("an upstream signature over a different registry identity was accepted")
	}
}
