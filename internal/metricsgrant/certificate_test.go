// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

type grantCertificate struct {
	leaf *x509.Certificate
	key  crypto.Signer
}

func issueGrantCertificate(t *testing.T, template *x509.Certificate, issuer *grantCertificate, key crypto.Signer) grantCertificate {
	t.Helper()
	if key == nil {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = generated
	}
	parent, signingKey := template, key
	if issuer != nil {
		parent, signingKey = issuer.leaf, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signingKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return grantCertificate{leaf: leaf, key: key}
}

func grantRoots(certificates ...grantCertificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, cert := range certificates {
		pool.AddCert(cert.leaf)
	}
	return pool
}

func caTemplate(name string, now time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
}

func leafTemplate(t *testing.T, uri string, use x509.ExtKeyUsage, now time.Time) *x509.Certificate {
	t.Helper()
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: uri}, URIs: []*url.URL{parsed},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use},
	}
}

func clientTemplate(t *testing.T, uri string, now time.Time) *x509.Certificate {
	t.Helper()
	return leafTemplate(t, uri, x509.ExtKeyUsageClientAuth, now)
}

func registeredSubjectAltName(t *testing.T, uri string) pkix.Extension {
	t.Helper()
	id, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 10})
	if err != nil {
		t.Fatal(err)
	}
	var registeredID asn1.RawValue
	if rest, err := asn1.Unmarshal(id, &registeredID); err != nil || len(rest) != 0 {
		t.Fatalf("invalid registered ID fixture: %v", err)
	}
	encoded, err := asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)},
		{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: registeredID.Bytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: encoded}
}

func grantClientState(t *testing.T, now time.Time, template *x509.Certificate) *tls.ConnectionState {
	t.Helper()
	ca := issueGrantCertificate(t, caTemplate("mTLS Test CA", now), nil, nil)
	client := issueGrantCertificate(t, template, &ca, nil)
	verified, err := client.leaf.Verify(x509.VerifyOptions{
		Roots: grantRoots(ca), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{client.leaf}, VerifiedChains: verified}
}

func TestSigningPublicKeyRequiresDirectInstalledCAAndExactCodeSigningIdentity(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	installed := issueGrantCertificate(t, caTemplate("Installed System CA", now), nil, nil)
	other := issueGrantCertificate(t, caTemplate("Installed System CA", now), nil, nil)
	intermediate := issueGrantCertificate(t, caTemplate("Intermediate CA", now), &installed, nil)
	roots := grantRoots(installed)
	newLeaf := func() *x509.Certificate {
		return leafTemplate(t, metricsgrant.SigningIdentity, x509.ExtKeyUsageCodeSigning, now)
	}
	gold := issueGrantCertificate(t, newLeaf(), &installed, nil)
	if got, ok := metricsgrant.SigningPublicKey(gold.leaf.Raw, roots, now); !ok || !slices.Equal(got, gold.key.Public().(ed25519.PublicKey)) {
		t.Fatalf("installed operation signer rejected: key length=%d ok=%v", len(got), ok)
	}
	extraName := registeredSubjectAltName(t, metricsgrant.SigningIdentity)
	for name, change := range map[string]func(*x509.Certificate){
		"different service": func(c *x509.Certificate) { c.URIs = clientTemplate(t, metricsgrant.APICaller, now).URIs },
		"TLS gateway role":  func(c *x509.Certificate) { c.URIs = clientTemplate(t, metricsgrant.GatewayCaller, now).URIs },
		"missing URI":       func(c *x509.Certificate) { c.URIs = nil },
		"multiple URIs":     func(c *x509.Certificate) { c.URIs = append(c.URIs, c.URIs[0]) },
		"extra DNS identity": func(c *x509.Certificate) {
			c.DNSNames = []string{"gateway.example.test"}
		},
		"extra IP identity":    func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} },
		"extra email identity": func(c *x509.Certificate) { c.EmailAddresses = []string{"gateway@example.test"} },
		"extra registered ID":  func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{extraName} },
		"TLS EKU":              func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"missing EKU":          func(c *x509.Certificate) { c.ExtKeyUsage = nil },
		"additional EKU":       func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) },
		"unknown EKU": func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 55555, 9}}
		},
		"missing signing use": func(c *x509.Certificate) { c.KeyUsage = 0 },
		"extra key use":       func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment },
		"CA signer":           func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true },
		"expired":             func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Second) },
		"exact expiry":        func(c *x509.Certificate) { c.NotAfter = now },
		"future certificate":  func(c *x509.Certificate) { c.NotBefore = now.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			template := newLeaf()
			change(template)
			leaf := issueGrantCertificate(t, template, &installed, nil)
			if got, ok := metricsgrant.SigningPublicKey(leaf.leaf.Raw, roots, now); ok || got != nil {
				t.Fatalf("accepted wrongly profiled signer: key length=%d ok=%v", len(got), ok)
			}
		})
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire := gold.leaf.Raw
	fromIntermediate := issueGrantCertificate(t, newLeaf(), &intermediate, nil).leaf.Raw
	for name, tc := range map[string]struct {
		wire  []byte
		roots *x509.CertPool
	}{
		"empty DER":                 {nil, roots},
		"trailing DER bytes":        {append(slices.Clone(wire), 0), roots},
		"no installed roots":        {wire, nil},
		"empty roots":               {wire, grantRoots()},
		"different CA, same name":   {issueGrantCertificate(t, newLeaf(), &other, nil).leaf.Raw, roots},
		"wrong trusted CA":          {wire, grantRoots(other)},
		"intermediate issuer":       {fromIntermediate, roots},
		"intermediate in CA bundle": {fromIntermediate, grantRoots(installed, intermediate)},
		"non-Ed25519 signing key":   {issueGrantCertificate(t, newLeaf(), &installed, ecdsaKey).leaf.Raw, roots},
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := metricsgrant.SigningPublicKey(tc.wire, tc.roots, now); ok || got != nil {
				t.Fatalf("accepted signer outside pinned CA profile: key length=%d ok=%v", len(got), ok)
			}
		})
	}
}

func TestClientPeerRequiresVerifiedTLS13AndExactClientIdentity(t *testing.T) {
	now := time.Now()
	const caller = metricsgrant.GatewayCaller
	good := grantClientState(t, now, clientTemplate(t, caller, now))
	if !metricsgrant.ClientPeer(good, caller, now) {
		t.Fatal("verified Gateway mTLS certificate rejected")
	}
	wrongIdentity := grantClientState(t, now, clientTemplate(t, metricsgrant.APICaller, now))
	if metricsgrant.ClientPeer(wrongIdentity, caller, now) || metricsgrant.VerifiedClient(*wrongIdentity, caller) {
		t.Fatal("API certificate accepted as a Gateway client")
	}
	for name, change := range map[string]func(*tls.ConnectionState){
		"incomplete handshake": func(s *tls.ConnectionState) { s.HandshakeComplete = false },
		"TLS 1.2":              func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"no peer certificate":  func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		"unverified chain":     func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"unrelated verified chain": func(s *tls.ConnectionState) {
			s.VerifiedChains = wrongIdentity.VerifiedChains
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := *good
			change(&state)
			if metricsgrant.ClientPeer(&state, caller, now) {
				t.Fatal("accepted client beyond its verified TLS identity")
			}
		})
	}
	extraName := registeredSubjectAltName(t, caller)
	for name, change := range map[string]func(*x509.Certificate){
		"wrong EKU":      func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning} },
		"additional EKU": func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) },
		"unknown EKU": func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 55555, 9}}
		},
		"no signing use":  func(c *x509.Certificate) { c.KeyUsage = 0 },
		"extra key usage": func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment },
		"additional URI":  func(c *x509.Certificate) { c.URIs = append(c.URIs, c.URIs[0]) },
		"DNS identity":    func(c *x509.Certificate) { c.DNSNames = []string{"gateway.example.test"} },
		"IP identity":     func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} },
		"email identity":  func(c *x509.Certificate) { c.EmailAddresses = []string{"gateway@example.test"} },
		"registered ID":   func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{extraName} },
	} {
		t.Run(name, func(t *testing.T) {
			template := clientTemplate(t, caller, now)
			change(template)
			state := grantClientState(t, now, template)
			if metricsgrant.ClientPeer(state, caller, now) || metricsgrant.VerifiedClient(*state, caller) {
				t.Fatal("accepted a certificate outside the client-only profile")
			}
		})
	}
	if metricsgrant.ClientPeer(nil, caller, now) || metricsgrant.ClientPeer(good, caller, now.Add(61*time.Minute)) {
		t.Fatal("accepted a missing or expired peer certificate")
	}
}

func TestVerifiedClientBindsTheVerifiedChainBeforeHandshakeCompletes(t *testing.T) {
	now := time.Now()
	const caller = metricsgrant.GatewayCaller
	good := grantClientState(t, now, clientTemplate(t, caller, now))
	checking := *good
	checking.HandshakeComplete = false
	if !metricsgrant.VerifiedClient(checking, caller) || metricsgrant.ClientPeer(&checking, caller, now) {
		t.Fatal("the TLS verification callback and completed peer admission use different handshake stages")
	}
	past := now.Add(-2 * time.Hour)
	expired := grantClientState(t, past, clientTemplate(t, caller, past))
	if metricsgrant.VerifiedClient(*expired, caller) {
		t.Fatal("accepted a chain that expired after it was verified")
	}
	other := grantClientState(t, now, clientTemplate(t, metricsgrant.APICaller, now))
	for name, chains := range map[string][][]*x509.Certificate{
		"no verified chains": nil,
		"empty chain":        {nil},
		"nil leaf":           {{nil}},
		"other caller":       other.VerifiedChains,
	} {
		t.Run(name, func(t *testing.T) {
			candidate := checking
			candidate.VerifiedChains = chains
			if metricsgrant.VerifiedClient(candidate, caller) {
				t.Fatal("accepted a presented leaf without its verified chain")
			}
		})
	}
}
