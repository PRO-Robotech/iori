// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenBaoBootstrapReadsOnlyBoundPublicCertificates(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey, serverKey := newKey(), newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "openbao-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	issue := func(template *x509.Certificate, subject, signer *ecdsa.PrivateKey) []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &subject.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	root := issue(ca, caKey, caKey)
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"},
	}
	check := func(t *testing.T, caPEM, serverPEM []byte, ok bool) {
		t.Helper()
		dir := t.TempDir()
		for name, data := range map[string][]byte{"openbao-ca.crt": caPEM, "openbao.crt": serverPEM} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := verifyBootstrapTLS(dir, now); (err == nil) != ok {
			t.Fatalf("expected success=%v, got %v", ok, err)
		}
	}
	valid := issue(&leaf, serverKey, caKey)
	check(t, root, valid, true)
	check(t, root, append(append([]byte{}, valid...), root...), false)
	check(t, append([]byte("unexpected preamble\n"), root...), valid, false)
	check(t, root, issue(&leaf, serverKey, newKey()), false)
	check(t, root, issue(&leaf, caKey, caKey), false)
	check(t, root, root, false)
	expired := leaf
	expired.NotAfter = now
	check(t, root, issue(&expired, serverKey, caKey), false)
	client := leaf
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	check(t, root, issue(&client, serverKey, caKey), false)
	leaf.DNSNames = leaf.DNSNames[1:]
	check(t, root, issue(&leaf, serverKey, caKey), false)
}

func TestProjectionRejectsFormerSecretWriters(t *testing.T) {
	for _, namespace := range []string{"prt-iori", "prt-kaname", "prt-envoy", "prt-zot", "prt-cnpg"} {
		cfg := ProjectionConfig{Version: 1, APIServiceIP: "10.96.0.1", Namespace: namespace}
		if err := ProjectKeys(t.Context(), cfg); err == nil || err.Error() != "invalid OpenBao bootstrap certificate configuration" {
			t.Fatalf("expected refusal before file or API access for %s, got %v", namespace, err)
		}
	}
}

func TestUnifiedOpenBaoReadsOnlyTheCurrentBootstrapCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	leaf := &x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	for _, tc := range []struct {
		name string
		edit func(*bootstrapCertificate)
	}{
		{"ready and current", nil},
		{"wrong resource", func(c *bootstrapCertificate) { c.Metadata.Name = "different" }},
		{"wrong Helm owner", func(c *bootstrapCertificate) { c.Metadata.Annotations["meta.helm.sh/release-name"] = "different" }},
		{"wrong Secret", func(c *bootstrapCertificate) { c.Spec.SecretName = "different" }},
		{"wrong certificate issuer", func(c *bootstrapCertificate) { c.Spec.IssuerRef.Name = "different" }},
		{"missing service DNS", func(c *bootstrapCertificate) { c.Spec.DNSNames = c.Spec.DNSNames[1:] }},
		{"extra usage", func(c *bootstrapCertificate) { c.Spec.Usages = append(c.Spec.Usages, "client auth") }},
		{"stale readiness", func(c *bootstrapCertificate) { c.Status.Conditions[0].ObservedGeneration-- }},
		{"other projection", func(c *bootstrapCertificate) { c.Status.NotBefore = c.Status.NotBefore.Add(-time.Second) }},
		{"not ready", func(c *bootstrapCertificate) { c.Status.Conditions[0].Status = "False" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var certificate bootstrapCertificate
			certificate.APIVersion, certificate.Kind = "cert-manager.io/v1", "Certificate"
			certificate.Metadata.configMetadata = configMetadata{
				Name: bootstrapCertificateName, Namespace: openBaoNamespace, UID: "uid", ResourceVersion: "10",
				Annotations: map[string]string{"meta.helm.sh/release-name": "openbao", "meta.helm.sh/release-namespace": openBaoNamespace},
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			}
			certificate.Metadata.Generation = 3
			certificate.Spec.SecretName, certificate.Spec.CommonName = "openbao-tls", OpenBaoServerName
			certificate.Spec.IssuerRef.Name, certificate.Spec.IssuerRef.Kind, certificate.Spec.IssuerRef.Group = "iori-kind-openbao-ca", "Issuer", "cert-manager.io"
			certificate.Spec.DNSNames = []string{OpenBaoServerName, "openbao", "openbao.prt-openbao.svc"}
			certificate.Spec.Usages = []string{"server auth", "digital signature"}
			certificate.Status.NotBefore, certificate.Status.NotAfter = leaf.NotBefore, leaf.NotAfter
			if err := json.Unmarshal([]byte(`[{"type":"Ready","status":"True","observedGeneration":3}]`), &certificate.Status.Conditions); err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				tc.edit(&certificate)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != bootstrapCertificatePath || r.URL.RawQuery != "" {
					t.Error("unexpected route in Kubernetes readback")
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(certificate)
			}))
			defer server.Close()
			origin, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			api := kubernetesAPI{client: server.Client(), origin: *origin}
			if err := api.verifyBootstrapCertificate(t.Context(), leaf, now); (err == nil) != (tc.edit == nil) {
				t.Fatalf("unexpected bootstrap readback result: %v", err)
			}
		})
	}
}
