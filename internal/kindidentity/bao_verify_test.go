// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestBaoIssuerInventoryPinnedByPurpose(t *testing.T) {
	_, anchors := kindPKIFixture(t)
	now := time.Now()
	if err := validateKindAnchors(anchors, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if validateKindAnchors(anchors, now.Add(kindPKICATTL)) == nil {
		t.Fatal("accepted expired issuer")
	}
	for _, key := range []string{"root.crt", "kaname-internal.ca.crt", "kaname-login-edge.ca.crt", "native-admission-client.ca.crt", "image-signing.ca.crt", "iori-postgres.anchor.crt", "kaname-postgres.anchor.crt", "other.pem"} {
		bad := maps.Clone(anchors)
		bad[key] = anchors["iori-server.ca.crt"]
		if validateKindAnchors(bad, now) == nil {
			t.Fatalf("accepted wrong CA %q", key)
		}
	}
}

func TestBaoCertificateProjection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	public := map[string]string{"root.crt": kindPKIPublicPEM(root)}
	for i, role := range kindPKIRoles {
		key := kindPKITestKey(t)
		ca := kindPKITestCA(t, "Iori Kind "+role.authority+" CA", int64(10+i), 0, now, kindPKICATTL, key, root, rootKey)
		public[role.name+".issuer.crt"] = kindPKIPublicPEM(ca)
		spec := &x509.Certificate{
			SerialNumber: big.NewInt(100), NotBefore: now.Add(-30 * time.Second), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		spec.DNSNames = role.dns
		if role.ip != "" {
			spec.IPAddresses = []net.IP{net.ParseIP(role.ip)}
		}
		if role.dualTLS {
			spec.ExtKeyUsage = append(spec.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}
		if role.commonName != "" {
			spec.Subject.CommonName = role.commonName
			spec.ExtKeyUsage = nil
			if role.databaseUser || role.authority == "projection-client" {
				spec.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			}
			if role.codeSigning {
				spec.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
			}
		}
		if role.uri != "" {
			u, err := url.Parse(role.uri)
			if err != nil {
				t.Fatal(err)
			}
			spec.URIs = []*url.URL{u}
			if len(role.dns) == 0 {
				spec.ExtKeyUsage[0] = x509.ExtKeyUsageClientAuth
			}
		}
		var pub any = &kindPKITestKey(t).PublicKey
		if role.ed25519 {
			p, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = p
		}
		issue := func(template *x509.Certificate) string {
			raw, err := x509.CreateCertificate(rand.Reader, template, ca, pub, key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				t.Fatal(err)
			}
			return kindPKIPublicPEM(cert)
		}
		leaf := issue(spec)
		public[role.name+".crt"] = leaf + kindPKIPublicPEM(ca)
		if !validKindLeaf([]byte(leaf), role, ca, root, now) || !validKindLeaf([]byte(public[role.name+".crt"]+public["root.crt"]), role, ca, root, now) {
			t.Fatalf("refused valid %s chain", role.name)
		}
		for _, edit := range []func(*x509.Certificate){
			func(c *x509.Certificate) { c.Subject.CommonName = "arbitrary" },
			func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "*.svc") },
			func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} },
			func(c *x509.Certificate) {
				if role.databaseUser || role.authority == "projection-client" {
					c.ExtKeyUsage = nil
				} else {
					c.IsCA = true
					c.BasicConstraintsValid = true
				}
			},
			func(c *x509.Certificate) { c.NotAfter = now.Add(48 * time.Hour) },
			func(c *x509.Certificate) { c.EmailAddresses = []string{"other@example.com"} },
			func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.96.0.51")} },
			func(c *x509.Certificate) {
				c.URIs = append(c.URIs, &url.URL{Scheme: "spiffe", Host: "iori-kind.local", Path: "/unexpected"})
			},
		} {
			bad := *spec
			edit(&bad)
			if validKindLeaf([]byte(issue(&bad)), role, ca, root, now) {
				t.Fatalf("accepted invalid %s identity", role.name)
			}
		}
		for _, bad := range []string{leaf + "garbage", leaf + public["root.crt"], leaf + leaf, "-----BEGIN CERTIFICATE-----\n" + leaf} {
			if validKindLeaf([]byte(bad), role, ca, root, now) {
				t.Fatalf("accepted malformed %s chain", role.name)
			}
		}
	}
	read := func(name string) ([]byte, error) {
		value, ok := public[name]
		if !ok {
			return nil, errors.New("missing public file")
		}
		return []byte(value), nil
	}
	for _, ns := range []string{"prt-iori", "prt-kaname", "prt-openbao", "prt-zot", "prt-envoy"} {
		publications, err := verifiedPublications(ns, now.Add(time.Hour), read)
		if err != nil {
			t.Fatal(err)
		}
		switch ns {
		case "prt-iori":
			pins := publications[ioriPublicMap]
			if len(publications) != 2 || !validProjectionPins(publications[projectionPublicMap]) || len(pins) != 11 || !validIoriPins(pins) {
				t.Fatal("expected seven WAL SPKIs and four public signing keys")
			}
			for _, change := range []func(map[string]string){
				func(m map[string]string) { delete(m, "controller-wal.spki.sha256") },
				func(m map[string]string) { m["unrelated"] = "unexpected" },
				func(m map[string]string) { m["delivery-proof.ed25519"] = m["workload-owner.ed25519"] },
				func(m map[string]string) { m["delivery-proof.ed25519"] = "not-a-public-key" },
				func(m map[string]string) { m["controller-wal.spki.sha256"] = m["proof-to-wal.spki.sha256"] },
			} {
				bad := maps.Clone(pins)
				change(bad)
				if validIoriPins(bad) {
					t.Fatal("accepted untrusted or incomplete public pin inventory")
				}
			}
		case "prt-kaname":
			if len(publications) != 2 || !validSPKIHash(publications[kanamePublicMap][kanamePublicDigest]) ||
				!validSPKIHash(publications[kanameServerMap][kanameServerDigest]) {
				t.Fatal("missing bootstrap signing digest or server SPKI")
			}
		default:
			if len(publications) != 0 {
				t.Fatal("unexpected publication outside application namespaces")
			}
		}
	}
	public["kaname-internal.issuer.crt"] = public["kaname-login-edge.issuer.crt"]
	if verifyBaoCertificates("prt-iori", now, read) == nil || verifyBaoCertificates("foreign", now, read) == nil {
		t.Fatal("wrong boundary accepted")
	}
}
