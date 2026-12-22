// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"
)

func TestKyvernoWebhookTrust(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	pem := trustManagerPEM(root)
	got, err := kyvernoWebhookTrust(pem, now)
	if err != nil || got.namespace != "prt-kyverno" || len(got.secrets) != 2 {
		t.Fatalf("invalid Kyverno CA projection: %v", err)
	}
	names := map[string]bool{
		"iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca":           true,
		"kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca": true,
	}
	for _, secret := range got.secrets {
		if !names[secret.Metadata.Name] || secret.Metadata.Namespace != got.namespace || !secret.Immutable ||
			secret.Type != "Opaque" || len(secret.Data) != 1 || !bytes.Equal(secret.Data["tls.crt"], pem) {
			t.Fatalf("unexpected trust Secret for %s", secret.Metadata.Name)
		}
		delete(names, secret.Metadata.Name)
	}
	issuer := kindPKITestCA(t, "Iori Kind kyverno-admission CA", 2, 0, now, kindPKICATTL, kindPKITestKey(t), root, rootKey)
	for _, tc := range []struct {
		name  string
		value []byte
		at    time.Time
	}{
		{"empty", nil, now},
		{"malformed", []byte("invalid"), now},
		{"intermediate", trustManagerPEM(issuer), now},
		{"multiple certificates", bytes.Join([][]byte{pem, pem}, []byte("\n")), now},
		{"trailing LF", []byte(kindPKIPublicPEM(root)), now},
		{"expired", pem, root.NotAfter.Add(time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := kyvernoWebhookTrust(tc.value, tc.at); err == nil || len(got.secrets) != 0 {
				t.Fatal("published invalid Kyverno trust material")
			}
		})
	}
}

// Check the service names kube-apiserver uses independently of the role inventory.
func checkSystemWebhookNames(t *testing.T, root *x509.Certificate, public map[string]string, read func(string) ([]byte, error), now time.Time) {
	t.Helper()
	services := map[string]string{
		"cnpg-webhook":      "cnpg-webhook-service.prt-cnpg.svc",
		"kyverno-admission": "iori-kyverno-svc.prt-kyverno.svc",
		"kyverno-cleanup":   "kyverno-cleanup-controller.prt-kyverno.svc",
		"victoria-webhook":  "iori-victoria-operator.prt-observability.svc",
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	seen := map[string]bool{}
	for _, role := range kindPKIRoles {
		if role.authority != kindRootAuthority {
			continue
		}
		if services[role.name] == "" || seen[role.name] {
			t.Fatalf("unexpected direct role %s", role.name)
		}
		seen[role.name] = true
		leaves, err := verifyBaoCertificates([]kindPKIRole{role}, now, read)
		if err != nil {
			t.Fatal(err)
		}
		cert := leaves[role.name]
		for other, dns := range services {
			opts := x509.VerifyOptions{Roots: roots, CurrentTime: now, DNSName: dns}
			if _, err := cert.Verify(opts); (err == nil) != (role.name == other) {
				t.Fatalf("%s unexpected server verification for %s: %v", role.name, dns, err)
			}
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
			t.Fatalf("accepted server %s as a client", role.name)
		}
		key := role.name + ".crt"
		leaf := public[key]
		public[key] += public["root.crt"]
		if _, err := verifyBaoCertificates([]kindPKIRole{role}, now, read); err == nil {
			t.Fatalf("accepted an embedded root for %s", role.name)
		}
		public[key] = leaf
	}
	if len(seen) != len(services) {
		t.Fatalf("missing direct webhook in %v", seen)
	}
}
