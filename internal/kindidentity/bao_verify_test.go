// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBaoIssuerInventoryPinnedByPurpose(t *testing.T) {
	_, anchors := kindPKIFixture(t)
	now := time.Now()
	if err := validateKindAnchors(anchors, now.Add(2*time.Hour), fullKindPKIProfile); err != nil {
		t.Fatal(err)
	}
	if validateKindAnchors(anchors, now.Add(kindPKICATTL), fullKindPKIProfile) == nil {
		t.Fatal("accepted expired issuer")
	}
	for _, key := range []string{"root.crt", "kaname-internal.ca.crt", "kaname-login-edge.ca.crt", "native-admission-server.ca.crt", "image-signing.ca.crt", "application-publisher-client.ca.crt", "iori-postgres.anchor.crt", "kaname-postgres.anchor.crt", "other.pem"} {
		bad := maps.Clone(anchors)
		bad[key] = anchors["backend-servers.ca.crt"]
		if validateKindAnchors(bad, now, fullKindPKIProfile) == nil {
			t.Fatalf("accepted wrong CA %q", key)
		}
	}
}

func TestBaoAnchorCatalogueRequiresItsExactProfile(t *testing.T) {
	_, base := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	_, full := kindPKIFixture(t)
	now := time.Now()
	if err := validateKindAnchors(base, now, unifiedKindPKIProfile); err != nil {
		t.Fatal(err)
	}
	if validateKindAnchors(full, now, unifiedKindPKIProfile) == nil || validateKindAnchors(base, now, fullKindPKIProfile) == nil {
		t.Fatal("accepted a public catalogue from a different certificate profile")
	}
	retired := maps.Clone(full)
	retired["d5-reference-client.ca.crt"] = full["d5-lease-client.ca.crt"]
	if validateKindAnchors(retired, now, fullKindPKIProfile) == nil {
		t.Fatal("full profile accepted the retired reference issuer")
	}
	// Recomputed digests cannot legitimize a certificate with a different
	// role, an additional issuer, or an alternate PEM representation.
	for _, tc := range []struct{ name, key, value string }{
		{"extra issuer", "d5-reference-client.ca.crt", full["d5-lease-client.ca.crt"]},
		{"missing database binding issuer", kindD5BindingClientCA + ".ca.crt", ""},
		{"database binding issuer swap", kindD5BindingClientCA + ".ca.crt", base["openbao-server.ca.crt"]},
		{"issuer swap", "kaname-login-edge.ca.crt", base["kaname-internal.ca.crt"]},
		{"anchor swap", "iori-postgres.anchor.crt", base["kaname-postgres.anchor.crt"]},
		{"trailing line break", "kaname-server.ca.crt", base["kaname-server.ca.crt"] + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := maps.Clone(base)
			if tc.value == "" {
				delete(altered, tc.key)
			} else {
				altered[tc.key] = tc.value
			}
			if validateKindAnchors(altered, now, unifiedKindPKIProfile) == nil {
				t.Fatalf("accepted an invalid public trust entry %s", tc.key)
			}
		})
	}
}

func TestBaoCertificateProjection(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	public := map[string]string{"root.crt": kindPKIPublicPEM(root)}
	type authority struct {
		key  *ecdsa.PrivateKey
		cert *x509.Certificate
	}
	authorities := map[string]authority{kindRootAuthority: {key: rootKey, cert: root}}
	publisherKey := kindPKITestKey(t)
	var sharedPublisherClient string
	for i, role := range append(slices.Clone(kindPKIRoles[:]), databaseOperatorFenceSigningRole) {
		issuer, exists := authorities[role.authority]
		if !exists {
			issuer.key = kindPKITestKey(t)
			issuer.cert = kindPKITestCA(t, "Iori Kind "+role.authority+" CA", int64(10+i), 0, now, kindPKICATTL, issuer.key, root, rootKey)
			authorities[role.authority] = issuer
		}
		ca := issuer.cert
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
			if role.databaseUser || kindCommonNameClient(role) {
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
		if role.name == "application-publisher" {
			pub = &publisherKey.PublicKey
		}
		if role.ed25519 {
			p, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = p
		} else if role.operatorRSA {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			pub = &k.PublicKey
		}
		issue := func(template *x509.Certificate) string {
			raw, err := x509.CreateCertificate(rand.Reader, template, ca, pub, issuer.key)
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
		if role.name == "iori-controller-database-provider-server" || role.name == "d5-lease-server" {
			testDatabaseWorkloadServerTrust(t, role, spec, ca, root, issue)
		}
		public[role.name+".crt"] = leaf
		if verifiedKindLeaf([]byte(leaf), role, ca, root, now) == nil {
			t.Fatalf("refused valid %s leaf", role.name)
		}
		if role.authority == kindRootAuthority {
			// The old per-webhook issuer must not be accepted even with identical SANs.
			oldKey := kindPKITestKey(t)
			old := kindPKITestCA(t, "Iori Kind "+role.name+" CA", int64(400+i), 0, now, kindPKICATTL, oldKey, root, rootKey)
			der, err := x509.CreateCertificate(rand.Reader, spec, old, pub, oldKey)
			if err != nil {
				t.Fatal(err)
			}
			stale, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if verifiedParsedKindLeaf(stale, role, old, root, now) != nil || verifiedParsedKindLeaf(stale, role, root, root, now) != nil {
				t.Fatalf("accepted a stale issuer for %s", role.name)
			}
		} else {
			public[role.name+".issuer.crt"] = kindPKIPublicPEM(ca)
			public[role.name+".crt"] += kindPKIPublicPEM(ca)
			if verifiedKindLeaf([]byte(public[role.name+".crt"]+public["root.crt"]), role, ca, root, now) == nil {
				t.Fatalf("refused valid %s chain", role.name)
			}
		}
		for _, edit := range []func(*x509.Certificate){
			func(c *x509.Certificate) { c.Subject.CommonName = "arbitrary" },
			func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "*.svc") },
			func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} },
			func(c *x509.Certificate) {
				if role.databaseUser || kindCommonNameClient(role) {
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
			if verifiedKindLeaf([]byte(issue(&bad)), role, ca, root, now) != nil {
				t.Fatalf("accepted invalid %s identity", role.name)
			}
		}
		for _, bad := range []string{leaf + "garbage", leaf + public["root.crt"], leaf + leaf, "-----BEGIN CERTIFICATE-----\n" + leaf} {
			if verifiedKindLeaf([]byte(bad), role, ca, root, now) != nil {
				t.Fatalf("accepted malformed %s chain", role.name)
			}
		}
		if role.name == kindPublisherClient {
			pub = &publisherKey.PublicKey
			sharedPublisherClient = issue(spec) + kindPKIPublicPEM(ca)
		}
	}
	read := func(name string) ([]byte, error) {
		value, ok := public[name]
		if !ok {
			return nil, errors.New("missing public file")
		}
		return []byte(value), nil
	}
	checkSystemWebhookNames(t, root, public, read, now.Add(time.Hour))
	for _, ns := range []string{"prt-iori", "prt-kaname", "prt-openbao", "prt-zot", "prt-envoy", "prt-oci-publish", "prt-cnpg", "prt-kyverno", "prt-observability"} {
		publications, err := verifiedPublications(ns, "", "", now.Add(time.Hour), read)
		if err != nil {
			t.Fatal(err)
		}
		switch ns {
		case "prt-iori":
			pins := publications[ioriPublicMap]
			if len(publications) != 2 || len(pins) != 7 || !validIoriPins(pins) {
				t.Fatal("expected three component SPKIs and four public signing keys")
			}
			d5Pins := publications[d5CertificatePublicMap]
			if len(d5Pins) != 7 || d5Pins["iori-proxy-server.spki.sha256"] == "" || !validD5CertificatePins(d5Pins, "") {
				t.Fatal("expected seven D5 transport pins including the shared proxy")
			}
			t.Run("Iori base verifies every installed role before publishing pins", func(t *testing.T) {
				checksum := digest([]byte(strings.Join(ioriBaseCertificateRoles[:], "\n")))
				projected := map[string]string{"root.crt": public["root.crt"]}
				for _, role := range ioriBaseCertificateRoles {
					for _, suffix := range []string{".issuer.crt", ".crt"} {
						name := role + suffix
						projected[name] = public[name]
					}
				}
				readBase := func(name string) ([]byte, error) {
					value, ok := projected[name]
					if !ok {
						return nil, errors.New("missing public file")
					}
					return []byte(value), nil
				}
				base, err := verifiedPublications(ns, ioriBaseCertificateProfile, checksum, now, readBase)
				if err != nil {
					t.Fatal(err)
				}
				if len(base) != 1 || !maps.Equal(base[ioriPublicMap], pins) {
					t.Fatal("expected the complete Iori pin inventory")
				}
				if _, err := verifiedPublications(ns, "", "", now, readBase); err == nil {
					t.Fatal("full verifier accepted the base projection")
				}
				for missing := range projected {
					_, err := verifiedPublications(ns, ioriBaseCertificateProfile, checksum, now, func(name string) ([]byte, error) {
						if name == missing {
							return nil, errors.New("missing public file")
						}
						return readBase(name)
					})
					if err == nil {
						t.Errorf("base published pins without %s", missing)
					}
				}
				for _, test := range []struct{ ns, profile, checksum string }{
					{ns, ioriBaseCertificateProfile, ""},
					{ns, ioriBaseCertificateProfile, digest([]byte("different allowlist"))},
					{"prt-openbao", ioriBaseCertificateProfile, checksum},
					{ns, "unknown", checksum},
				} {
					if _, err := verifiedPublications(test.ns, test.profile, test.checksum, now, func(name string) ([]byte, error) {
						t.Fatalf("invalid profile tried to read %s", name)
						return nil, nil
					}); err == nil {
						t.Errorf("accepted invalid profile or allowlist in %s", test.ns)
					}
				}
			})
			t.Run("Iori database verifies the exact certificate projections before publishing", func(t *testing.T) {
				verifyIoriDatabaseProjection(t, public, publications, now)
			})
			bindingPin := "iori-proxy-to-database-binding-lease-client.spki.sha256"
			dataPin := "iori-proxy-to-database-data-lease-client.spki.sha256"
			wrongProxy := maps.Clone(d5Pins)
			wrongProxy[bindingPin] = wrongProxy[dataPin]
			if validD5CertificatePins(wrongProxy, "") {
				t.Fatal("accepted a single key for the binding and data lease callers")
			}
			delete(wrongProxy, bindingPin)
			if validD5CertificatePins(wrongProxy, "") {
				t.Fatal("accepted missing binding lease caller")
			}
			wrongD5 := maps.Clone(d5Pins)
			wrongD5["d5-signer-wal.spki.sha256"] = wrongD5["d5-lease-server.spki.sha256"]
			if validD5CertificatePins(wrongD5, "") {
				t.Fatal("accepted the same key for distinct D5 transport identities")
			}
			for _, change := range []func(map[string]string){
				func(m map[string]string) { delete(m, "iori-controller-to-proxy-client.spki.sha256") },
				func(m map[string]string) { m["unrelated"] = "unexpected" },
				func(m map[string]string) { m["delivery-proof.ed25519"] = m["workload-owner.ed25519"] },
				func(m map[string]string) { m["delivery-proof.ed25519"] = "not-a-public-key" },
				func(m map[string]string) {
					m["iori-controller-to-proxy-client.spki.sha256"] = m["iori-proxy-internal-client.spki.sha256"]
				},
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
		case "prt-oci-publish":
			spki, err := x509.MarshalPKIXPublicKey(&publisherKey.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			expected := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
			if len(publications) != 1 || !maps.Equal(publications["application-publisher-public"], map[string]string{"publisher-public.pem": string(expected)}) {
				t.Fatal("expected the verified application signer PKIX public key")
			}
		default:
			if len(publications) != 0 {
				t.Fatal("unexpected publication outside application namespaces")
			}
		}
	}
	publisher := []byte(public["application-publisher.crt"])
	carrier := []byte(public["launch-publisher.crt"])
	imageSigning := public["application-publisher.issuer.crt"]
	rootPEM := public["root.crt"]
	if err := VerifyApplicationPublisherCertificate(publisher, imageSigning, rootPEM, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyLaunchPublisherCertificate(carrier, imageSigning, rootPEM, now); err != nil {
		t.Fatal(err)
	}
	if VerifyApplicationPublisherCertificate(carrier, imageSigning, rootPEM, now) == nil ||
		VerifyLaunchPublisherCertificate(publisher, imageSigning, rootPEM, now) == nil ||
		VerifyApplicationPublisherCertificate(publisher, public["application-publisher-client.issuer.crt"], rootPEM, now) == nil ||
		VerifyApplicationPublisherCertificate(publisher, imageSigning, rootPEM, now.Add(25*time.Hour)) == nil {
		t.Fatal("accepted a certificate from a different role, issuer or validity period")
	}
	public["application-publisher-client.crt"] = sharedPublisherClient
	if _, err := verifiedPublications("prt-oci-publish", "", "", now, read); err == nil {
		t.Fatal("published a signing key shared with the TLS client")
	}
	public["application-publisher.crt"] = string(carrier)
	if publications, err := verifiedPublications("prt-oci-publish", "", "", now, read); err == nil || len(publications) != 0 {
		t.Fatal("published the carrier signer's key for application images")
	}
	public["kaname-internal.issuer.crt"] = public["iori-gateway-to-kaname-login-client.issuer.crt"]
	public["iori-gateway-to-kaname-client.issuer.crt"] = public["iori-gateway-to-kaname-login-client.issuer.crt"]
	for _, ns := range []string{"prt-iori", "prt-openbao", "foreign"} {
		if _, err := verifiedPublications(ns, "", "", now, read); err == nil {
			t.Fatalf("wrong boundary accepted for %s", ns)
		}
	}
}

func verifyIoriDatabaseProjection(t *testing.T, public map[string]string, full map[string]map[string]string, now time.Time) {
	t.Helper()
	const ns, profile = "prt-iori", "iori-database"
	names := slices.Concat(ioriBaseCertificateRoles[:], kindDatabaseTestRoles)
	slices.Sort(names)
	checksum := digest([]byte(strings.Join(names, "\n")))
	projected := map[string]string{"root.crt": public["root.crt"]}
	for _, name := range names {
		projected[name+".crt"] = public[name+".crt"]
		projected[name+".issuer.crt"] = public[name+".issuer.crt"]
	}
	read := func(name string) ([]byte, error) {
		if value := projected[name]; value != "" {
			return []byte(value), nil
		}
		return nil, errors.New("missing public file")
	}
	database, err := verifiedPublications(ns, profile, checksum, now, read)
	if err != nil {
		t.Fatal(err)
	}
	pinsWithoutFence := maps.Clone(database[ioriPublicMap])
	delete(pinsWithoutFence, databaseOperatorFenceRole+".ed25519")
	if len(database) != 4 || len(database[ioriPublicMap]) != 8 || !maps.Equal(pinsWithoutFence, full[ioriPublicMap]) {
		t.Fatal("expected all eight Iori public keys")
	}
	block, _ := pem.Decode([]byte(public[databaseAuditClientName+".crt"]))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("missing audit reader leaf in the fixture chain")
	}
	client, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !maps.Equal(database[databaseAuditClientMap], map[string]string{databaseAuditClientSPKI: digest(client.RawSubjectPublicKeyInfo)}) ||
		len(full[databaseAuditClientMap]) != 0 {
		t.Fatal("the exact database verifier must publish the separate OpenBao audit client pin")
	}
	readerBlock, _ := pem.Decode([]byte(public[cnpgAuditReaderClientName+".crt"]))
	if readerBlock == nil {
		t.Fatal("missing CNPG audit reader")
	}
	readerLeaf, err := x509.ParseCertificate(readerBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	targetBlock, _ := pem.Decode([]byte(public["iori-api-server.crt"]))
	if targetBlock == nil {
		t.Fatal("missing API target server leaf")
	}
	targetLeaf, err := x509.ParseCertificate(targetBlock.Bytes)
	if err != nil || !maps.Equal(database[cnpgCaptureClientsMap], map[string]string{
		"reader.spki.sha256":           digest(readerLeaf.RawSubjectPublicKeyInfo),
		"verifier.spki.sha256":         database[d5CertificatePublicMap]["iori-proxy-to-database-metadata-client.spki.sha256"],
		DatabaseEnrollmentAPIServerPin: digest(targetLeaf.RawSubjectPublicKeyInfo),
		"wal-server.spki.sha256":       database[d5CertificatePublicMap]["iori-proxy-server.spki.sha256"],
		databaseOperatorFencePublic:    database[ioriPublicMap][databaseOperatorFenceRole+".ed25519"],
	}) || len(full[cnpgCaptureClientsMap]) != 0 {
		t.Fatal("incorrect CNPG capture public verification profile")
	}
	databasePins, fullPins := database[d5CertificatePublicMap], full[d5CertificatePublicMap]
	want := make(map[string]string)
	for _, role := range []string{"d5-lease-server", "d5-signer-wal", "iori-controller-database-provider-server",
		"iori-proxy-to-database-binding-lease-client", "iori-proxy-to-database-data-lease-client", "iori-proxy-to-database-metadata-client", "iori-proxy-server"} {
		key := role + ".spki.sha256"
		if fullPins[key] == "" {
			t.Fatalf("test projection lacks %s", key)
		}
		want[key] = fullPins[key]
	}
	want[DatabaseEnrollmentAPIServerPin] = digest(targetLeaf.RawSubjectPublicKeyInfo)
	if !maps.Equal(databasePins, want) {
		t.Fatal("database published an incorrect set of D5 certificate pins")
	}
	duplicated := slices.Concat(names, names[:1])
	slices.Sort(duplicated)
	altered := slices.Clone(names)
	altered[0] = "d5-reference-wal"
	slices.Sort(altered)
	for _, tc := range []struct{ namespace, profile, checksum string }{
		{ns, profile, ""},
		{ns, profile, digest([]byte(strings.Join(duplicated, "\n")))},
		{ns, profile, digest([]byte(strings.Join(altered, "\n")))},
		{ns, profile, digest([]byte(strings.Join(ioriBaseCertificateRoles[:], "\n")))},
		{ns, "full", checksum},
		{"prt-kaname", profile, checksum},
	} {
		if out, err := verifiedPublications(tc.namespace, tc.profile, tc.checksum, now, func(name string) ([]byte, error) {
			t.Fatalf("invalid profile tried to read %s", name)
			return nil, nil
		}); err == nil || len(out) != 0 {
			t.Errorf("accepted inconsistent profile or allowlist in %s", tc.namespace)
		}
	}
	if out, err := verifiedPublications(ns, "", "", now, read); err == nil || len(out) != 0 {
		t.Fatal("full verifier accepted the database-only projection")
	}
	for missing := range projected {
		out, err := verifiedPublications(ns, profile, checksum, now, func(name string) ([]byte, error) {
			if name == missing {
				return nil, errors.New("missing public file")
			}
			return read(name)
		})
		if err == nil || len(out) != 0 {
			t.Errorf("database published pins without %s", missing)
		}
	}
	projected["iori-proxy-to-database-metadata-client.crt"] = projected["d5-signer-wal.crt"]
	if out, err := verifiedPublications(ns, profile, checksum, now, read); err == nil || len(out) != 0 {
		t.Fatal("database accepted a substituted certificate from the same issuer")
	}
	projected["iori-proxy-to-database-metadata-client.crt"] = public["iori-proxy-to-database-metadata-client.crt"]
	projected["iori-api-server.crt"] = projected["iori-proxy-server.crt"]
	if out, err := verifiedPublications(ns, profile, checksum, now, read); err == nil || len(out) != 0 {
		t.Fatal("database published an API pin from another serving identity")
	}
	checkD5PinPublicationProfiles(t, databasePins, fullPins)
}

func checkD5PinPublicationProfiles(t *testing.T, database, full map[string]string) {
	t.Helper()
	const databaseProfile = "iori-database"
	const bindingPin = "iori-proxy-to-database-binding-lease-client.spki.sha256"
	const dataPin = "iori-proxy-to-database-data-lease-client.spki.sha256"
	duplicate := maps.Clone(database)
	duplicate[bindingPin] = duplicate[dataPin]
	missing := maps.Clone(database)
	delete(missing, bindingPin)
	substituted := maps.Clone(missing)
	substituted["d5-reference-wal.spki.sha256"] = database[bindingPin]
	fullWithRetiredLeasePin := maps.Clone(full)
	fullWithRetiredLeasePin["d5-lease-client.spki.sha256"] = digest([]byte("retired lease caller"))
	databaseWithRetiredLeasePin := maps.Clone(database)
	databaseWithRetiredLeasePin["d5-lease-client.spki.sha256"] = fullWithRetiredLeasePin["d5-lease-client.spki.sha256"]
	missingTarget := maps.Clone(database)
	delete(missingTarget, DatabaseEnrollmentAPIServerPin)
	duplicateTarget := maps.Clone(database)
	duplicateTarget[DatabaseEnrollmentAPIServerPin] = database["iori-proxy-server.spki.sha256"]
	zeroTarget := maps.Clone(database)
	zeroTarget[DatabaseEnrollmentAPIServerPin] = strings.Repeat("0", 64)
	unexpectedTarget := maps.Clone(full)
	unexpectedTarget[DatabaseEnrollmentAPIServerPin] = database[DatabaseEnrollmentAPIServerPin]
	for _, tc := range []struct {
		name, profile string
		pins          map[string]string
		valid         bool
	}{
		{"full", "", full, true},
		{"database", databaseProfile, database, true},
		{"base", "iori-base", nil, false},
		{"unknown profile", "unknown", database, false},
		{"database pins in full", "", database, false},
		{"full pins in database", databaseProfile, full, false},
		{"retired lease caller in full", "", fullWithRetiredLeasePin, false},
		{"retired lease caller in database", databaseProfile, databaseWithRetiredLeasePin, false},
		{"duplicate pin", databaseProfile, duplicate, false},
		{"missing pin", databaseProfile, missing, false},
		{"unexpected pin replacing required name", databaseProfile, substituted, false},
		{"missing qualification target", databaseProfile, missingTarget, false},
		{"same pin for API and proxy", databaseProfile, duplicateTarget, false},
		{"zero qualification target", databaseProfile, zeroTarget, false},
		{"qualification target in full profile", "", unexpectedTarget, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const path = "/api/v1/namespaces/prt-iori/configmaps/iori-d5-certificates-public"
			cm := publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Immutable: true, Data: tc.pins,
				Metadata: configMetadata{Name: d5CertificatePublicMap, Namespace: "prt-iori", UID: "1", ResourceVersion: "1",
					Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
					Annotations: map[string]string{"meta.helm.sh/release-name": "iori", "meta.helm.sh/release-namespace": "prt-iori"},
				},
			}
			body, err := json.Marshal(cm)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			api := kubernetesAPI{
				origin: url.URL{Scheme: "https", Host: "192.0.2.10:6443"},
				client: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
					calls++
					if !tc.valid || req.Method != http.MethodGet || req.URL.Path != path {
						t.Fatalf("unexpected publication request %s %s", req.Method, req.URL.Path)
					}
					return authorizationReceiptHTTP(http.StatusOK, string(body), req), nil
				})},
			}
			err = api.publishProfilePublicTrust(t.Context(), d5CertificatePublicMap, tc.pins, tc.profile)
			if tc.valid && (err != nil || calls != 1) || !tc.valid && (err == nil || calls != 0) {
				t.Fatalf("checked profile %q with %d requests and result %v", tc.profile, calls, err)
			}
		})
	}
}

func TestUnifiedOpenBaoTrustUsesOnlyTheServingIssuer(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey, issuerKey, bootstrapKey, leafKey := kindPKITestKey(t), kindPKITestKey(t), kindPKITestKey(t), kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind openbao-server CA", 2, 0, now, kindPKICATTL, issuerKey, root, rootKey)
	bootstrap := bootstrapTestLeaf(t, bootstrapKey, now, nil)
	role := kindPKIRoles[0]
	for _, candidate := range kindPKIRoles {
		if candidate.name == "openbao-server" {
			role = candidate
			break
		}
	}
	servingLeaf := func(number int64) *x509.Certificate {
		spec := &x509.Certificate{
			SerialNumber: big.NewInt(number), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: role.dns,
		}
		raw, err := x509.CreateCertificate(rand.Reader, spec, issuer, &leafKey.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	first, renewed := servingLeaf(4), servingLeaf(5)
	rootPEM, issuerPEM, bootstrapPEM := kindPKIPublicPEM(root), kindPKIPublicPEM(issuer), kindPKIPublicPEM(bootstrap)
	chain := kindPKIPublicPEM(first) + issuerPEM
	files := map[string]string{
		"root.crt": rootPEM, "openbao-server.issuer.crt": issuerPEM,
		"openbao-transport.ca.crt": issuerPEM, bootstrapPublicFile: bootstrapPEM,
		"openbao-server.crt": chain,
	}
	check := func(files map[string]string) error {
		return verifyOpenBaoTransportAnchors(now, func(name string) ([]byte, error) {
			return []byte(files[name]), nil
		})
	}
	if err := check(files); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, value string }{
		{"openbao-server.crt", chain + rootPEM},
		{"openbao-server.crt", kindPKIPublicPEM(first)},
		{"openbao-server.crt", kindPKIPublicPEM(first) + bootstrapPEM},
		{"openbao-transport.ca.crt", rootPEM},
		{bootstrapPublicFile, issuerPEM},
		{bootstrapPublicFile, kindPKIPublicPEM(bootstrapTestLeaf(t, leafKey, now, nil))},
		{bootstrapPublicFile, ""},
	} {
		bad := maps.Clone(files)
		bad[tc.key] = tc.value
		if err := check(bad); err == nil {
			t.Fatalf("accepted widened or missing transport trust in %s", tc.key)
		}
	}
	files[bootstrapPublicFile] = kindPKIPublicPEM(bootstrapTestLeaf(t, rootKey, now, nil))
	if err := check(files); err == nil {
		t.Fatal("accepted working trust on the independent bootstrap listener")
	}
	// A cert-manager client holding the initial public bundle continues to
	// authenticate the new leaf during rotation using the same intermediate.
	audience := x509.NewCertPool()
	if !audience.AppendCertsFromPEM([]byte(chain)) {
		t.Fatal("invalid pinned cert-manager trust bundle")
	}
	if _, err := renewed.Verify(x509.VerifyOptions{Roots: audience, DNSName: OpenBaoServerName, CurrentTime: now}); err != nil {
		t.Fatalf("cert-manager trust did not cover renewal: %v", err)
	}
	if _, err := renewed.Verify(x509.VerifyOptions{Roots: func() *x509.CertPool {
		pool := x509.NewCertPool()
		pool.AddCert(bootstrap)
		return pool
	}(), DNSName: OpenBaoServerName, CurrentTime: now}); err == nil {
		t.Fatal("bootstrap trust unexpectedly authorized the steady listener")
	}
}
