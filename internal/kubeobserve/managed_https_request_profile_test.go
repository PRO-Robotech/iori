// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
)

func TestManagedHTTPSCertificateRequestFromCertManager(t *testing.T) {
	// Generated with pki.GenerateCSR and pki.EncodeCSR at cert-manager
	// v1.21.3 from an empty subject, app.example.test, ECDSA size 256 and
	// usages digital signature and server auth. The test key was discarded.
	const vendorCSR = `-----BEGIN CERTIFICATE REQUEST-----
MIIBEjCBuAIBADAAMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcUEGTu+LT8dz
y35vEchZNCpUoie/F/R4Y5ugPODm9M/UEoBZpNrNGZEdiG+clYtD2DVL2zVCa4BF
ytZ6t+ygo6BWMFQGCSqGSIb3DQEJDjFHMEUwHgYDVR0RAQH/BBQwEoIQYXBwLmV4
YW1wbGUudGVzdDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
CgYIKoZIzj0EAwIDSQAwRgIhAMbLulyQ61HSAqAoan3vOS0e6hNyI4GAkPcFGtgU
iF+eAiEA5IkTbeSPcf3T9ndEjolgJQQqPtmj8+61dqbtUnNalcI=
-----END CERTIFICATE REQUEST-----
`
	profile, target := managedHTTPSFixtureInputs()
	route := &ManagedHTTPSRoute{profile: profile, target: target, name: "app", hostname: "app.example.test"}
	spec := managedHTTPSCSRSpec(route, []byte(vendorCSR))
	spec["extra"] = map[string][]string{"authentication.kubernetes.io/pod-name": {"controller-1"}}
	csr, err := route.checkRequestProfile(marshalManagedHTTPSCSRSpec(t, spec))
	if err != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != route.hostname {
		t.Fatalf("stock cert-manager v1.21.3 CSR was not accepted: %v", err)
	}
}

func TestManagedHTTPSCertificateRequestSpec(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	route, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	key := managedHTTPSCSRKey(t, elliptic.P256())
	request := managedHTTPSCSR(t, managedHTTPSCSRTemplate(t, route.hostname), key)
	for _, tc := range []struct {
		name string
		edit func(httpsFixtureObject)
	}{
		{"missing CSR", func(spec httpsFixtureObject) { delete(spec, "request") }},
		{"invalid base64", func(spec httpsFixtureObject) { spec["request"] = "not base64" }},
		{"unrecognized field", func(spec httpsFixtureObject) { spec["dnsNames"] = []string{route.hostname} }},
		{"foreign issuer", func(spec httpsFixtureObject) {
			spec["issuerRef"] = managedHTTPSIssuerRef{Group: managedHTTPSCertGroup, Kind: "ClusterIssuer", Name: route.issuerRef().Name}
		}},
		{"foreign requester", func(spec httpsFixtureObject) { spec["username"] = "system:serviceaccount:tenant:application" }},
		{"stale requester lifetime", func(spec httpsFixtureObject) { spec["uid"] = routeReferenceTestUID(98) }},
		{"CA request", func(spec httpsFixtureObject) { spec["isCA"] = true }},
		{"default duration", func(spec httpsFixtureObject) { delete(spec, "duration") }},
		{"wrong duration", func(spec httpsFixtureObject) { spec["duration"] = "48h0m0s" }},
		{"invalid duration", func(spec httpsFixtureObject) { spec["duration"] = "24 hours" }},
		{"default usage", func(spec httpsFixtureObject) { delete(spec, "usages") }},
		{"duplicate usage", func(spec httpsFixtureObject) { spec["usages"] = []string{"digital signature", "digital signature"} }},
		{"CA usage", func(spec httpsFixtureObject) {
			spec["usages"] = []string{"digital signature", "server auth", "cert sign"}
		}},
		{"additional PEM block", func(spec httpsFixtureObject) { spec["request"] = append(append([]byte{}, request...), request...) }},
		{"leading data", func(spec httpsFixtureObject) { spec["request"] = append([]byte("leading data\n"), request...) }},
		{"trailing data", func(spec httpsFixtureObject) { spec["request"] = append(append([]byte{}, request...), 'x') }},
		{"damaged signature", func(spec httpsFixtureObject) {
			block, _ := pem.Decode(request)
			block.Bytes[len(block.Bytes)-1] ^= 1
			spec["request"] = pem.EncodeToMemory(block)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := managedHTTPSCSRSpec(route, request)
			tc.edit(spec)
			if csr, err := route.checkRequestProfile(marshalManagedHTTPSCSRSpec(t, spec)); csr != nil || !errors.Is(err, ErrManagedHTTPSMismatch) {
				t.Fatalf("got CSR %v and error %v, want managed HTTPS mismatch", csr, err)
			}
		})
	}
}

func TestManagedHTTPSSignedCertificateRequestProfile(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	route, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	key := managedHTTPSCSRKey(t, elliptic.P256())
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *x509.CertificateRequest, *ecdsa.PrivateKey) *ecdsa.PrivateKey
	}{
		{"wrong hostname", func(t *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions[0] = managedHTTPSCSRTemplate(t, "other.example.test").ExtraExtensions[0]
			return key
		}},
		{"additional DNS SAN", func(t *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions[0].Value = managedHTTPSCSRASN1(t, []asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(route.hostname)},
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("other.example.test")},
			})
			return key
		}},
		{"alternate SAN type hidden by Go", func(t *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions[0].Value = managedHTTPSCSRASN1(t, []asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(route.hostname)},
				{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3}}, // registeredID 1.2.3
			})
			return key
		}},
		{"nonempty subject", func(_ *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.Subject.Organization = []string{"other application"}
			return key
		}},
		{"additional CSR attribute", func(_ *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.Attributes = []pkix.AttributeTypeAndValueSET{{
				Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 2},
				Value: [][]pkix.AttributeTypeAndValue{{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: "unexpected"}}},
			}}
			return key
		}},
		{"CA basic constraints", func(t *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions = append(csr.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true,
				Value: managedHTTPSCSRASN1(t, struct{ CA bool }{true})})
			return key
		}},
		{"certificate signing key usage", func(t *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions[1].Value = managedHTTPSCSRASN1(t, asn1.BitString{Bytes: []byte{0x84}, BitLength: 6})
			return key
		}},
		{"client auth usage", func(t *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions[2].Value = managedHTTPSCSRASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}, {1, 3, 6, 1, 5, 5, 7, 3, 2}})
			return key
		}},
		{"missing encoded usages", func(_ *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.ExtraExtensions = csr.ExtraExtensions[:1]
			return key
		}},
		{"unexpected curve", func(t *testing.T, _ *x509.CertificateRequest, _ *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			return managedHTTPSCSRKey(t, elliptic.P384())
		}},
		{"unexpected signature algorithm", func(_ *testing.T, csr *x509.CertificateRequest, key *ecdsa.PrivateKey) *ecdsa.PrivateKey {
			csr.SignatureAlgorithm = x509.ECDSAWithSHA384
			return key
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := managedHTTPSCSRTemplate(t, route.hostname)
			request := managedHTTPSCSR(t, template, tc.edit(t, template, key))
			spec := managedHTTPSCSRSpec(route, request)
			if csr, err := route.checkRequestProfile(marshalManagedHTTPSCSRSpec(t, spec)); csr != nil || !errors.Is(err, ErrManagedHTTPSMismatch) {
				t.Fatalf("got CSR %v and error %v, want managed HTTPS mismatch", csr, err)
			}
		})
	}
}

func managedHTTPSCSRSpec(route *ManagedHTTPSRoute, request []byte) httpsFixtureObject {
	requester := route.profile.CertificateRequester
	return httpsFixtureObject{
		"issuerRef": route.issuerRef(), "request": request, "duration": "24h0m0s", "usages": []string{"digital signature", "server auth"},
		"username": "system:serviceaccount:" + requester.Namespace + ":" + requester.Name, "uid": requester.UID,
		"groups": []string{"system:serviceaccounts", "system:serviceaccounts:" + requester.Namespace, "system:authenticated"},
	}
}

func marshalManagedHTTPSCSRSpec(t *testing.T, spec httpsFixtureObject) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func managedHTTPSCSRKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func managedHTTPSCSRASN1(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func managedHTTPSCSRTemplate(t *testing.T, hostname string) *x509.CertificateRequest {
	t.Helper()
	return &x509.CertificateRequest{ExtraExtensions: []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: managedHTTPSCSRASN1(t, []asn1.RawValue{
			{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(hostname)},
		})},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: managedHTTPSCSRASN1(t, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: managedHTTPSCSRASN1(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})},
	}}
}

func managedHTTPSCSR(t *testing.T, template *x509.CertificateRequest, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}
