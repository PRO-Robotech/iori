//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestNativeJobServerPinRequiresTheProjectedServerIdentity(t *testing.T) {
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := x509.CreateCertificate(nil, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse(installationProxyServerURI)
	foreign, _ := url.Parse("spiffe://iori-kind.local/owners/foreign")
	origin, _ := url.Parse(installationProxyPolicyOrigin)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	owner := ownerhttp.Config{Origin: installationProxyPolicyOrigin, PeerURI: installationProxyServerURI, RootCAs: roots}
	var canonical [sha256.Size]byte
	for i, test := range []struct {
		name   string
		mutate func(*x509.Certificate, *ownerhttp.Config)
	}{
		{name: "installed certificate"}, {name: "rotated leaf with the installed key"},
		{name: "other component", mutate: func(c *x509.Certificate, _ *ownerhttp.Config) { c.URIs = []*url.URL{foreign} }},
		{name: "different DNS name", mutate: func(c *x509.Certificate, _ *ownerhttp.Config) { c.DNSNames = []string{"other.test"} }},
		{name: "expired", mutate: func(c *x509.Certificate, _ *ownerhttp.Config) { c.NotAfter = now.Add(-time.Minute) }},
		{name: "client certificate", mutate: func(c *x509.Certificate, _ *ownerhttp.Config) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}},
		{name: "wrong trust", mutate: func(_ *x509.Certificate, o *ownerhttp.Config) { o.RootCAs = x509.NewCertPool() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				DNSNames: []string{origin.Hostname()}, URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			config := owner
			if test.mutate != nil {
				test.mutate(leaf, &config)
			}
			der, err := x509.CreateCertificate(nil, leaf, root, key, private)
			if err != nil {
				t.Fatal(err)
			}
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			got, err := nativeJobServerPin(writeFile(t, protectedFixtureDir(t), "projected.crt", cert, 0600), config)
			if test.mutate != nil {
				if err == nil || got != ([sha256.Size]byte{}) {
					t.Fatal("invalid certificate produced a proxy pin")
				}
				return
			}
			if err != nil || got == ([sha256.Size]byte{}) || (i > 0 && got != canonical) {
				t.Fatalf("trusted certificate lost its SPKI identity: %v", err)
			}
			canonical = got
		})
	}
}
