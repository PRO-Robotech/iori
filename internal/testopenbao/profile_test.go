// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestLiveJWTIssuerProfilePins(t *testing.T) {
	const issuer = "https://kaname.example:8443"
	const audience = "urn:iori:vault:workload"
	endpoint := vaultkv.Endpoint{Origin: "https://127.0.0.1", KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth}
	good := JWTIssuerProfile{
		JWKSURL: issuer + "/.well-known/jwks.json", JWKSCAPEM: fixtureJWKSCAPEM(t), SigningAlgorithm: "RS256",
		RevisionDigest: "sha256:" + strings.Repeat("a", 64),
	}
	if !validLiveJWTIssuerProfile(endpoint, issuer, audience, good) {
		t.Fatal("live JWT profile with exact canonical pins was rejected")
	}

	for _, tc := range []struct {
		name     string
		issuer   string
		audience string
		change   func(*JWTIssuerProfile)
	}{
		{name: "issuer path", issuer: issuer + "/federation"},
		{name: "audience whitespace", audience: audience + " "},
		{name: "insecure issuer", issuer: "http://kaname.example:8443"},
		{name: "insecure JWKS URL", change: func(p *JWTIssuerProfile) { p.JWKSURL = "http://kaname.example:8443/jwks" }},
		{name: "missing JWKS path", change: func(p *JWTIssuerProfile) { p.JWKSURL = issuer }},
		{name: "foreign JWKS origin", change: func(p *JWTIssuerProfile) { p.JWKSURL = "https://elsewhere.example/jwks" }},
		{name: "JWKS query", change: func(p *JWTIssuerProfile) { p.JWKSURL += "?next=foreign" }},
		{name: "JWKS user info", change: func(p *JWTIssuerProfile) { p.JWKSURL = "https://user@kaname.example:8443/jwks" }},
		{name: "JWKS traversal", change: func(p *JWTIssuerProfile) { p.JWKSURL = issuer + "/x/../jwks" }},
		{name: "missing CA", change: func(p *JWTIssuerProfile) { p.JWKSCAPEM = "" }},
		{name: "mixed PEM", change: func(p *JWTIssuerProfile) {
			p.JWKSCAPEM += string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture")}))
		}},
		{name: "symmetric algorithm", change: func(p *JWTIssuerProfile) { p.SigningAlgorithm = "HS256" }},
		{name: "missing revision", change: func(p *JWTIssuerProfile) { p.RevisionDigest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate, pinnedIssuer, pinnedAudience := good, issuer, audience
			if tc.issuer != "" {
				pinnedIssuer = tc.issuer
			}
			if tc.audience != "" {
				pinnedAudience = tc.audience
			}
			if tc.change != nil {
				tc.change(&candidate)
			}
			if validLiveJWTIssuerProfile(endpoint, pinnedIssuer, pinnedAudience, candidate) {
				t.Fatal("invalid live JWT profile was accepted")
			}
		})
	}
}

func fixtureJWKSCAPEM(t *testing.T) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
