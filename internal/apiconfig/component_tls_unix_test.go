//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestInstalledProxyRetainsSeparateComponentIdentities(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	var serial int64 = 1
	issue := func(name, uri string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		serial++
		config, err := effectTestCertificate(t, dir, ca, key, name, uri, usage, serial).Load()
		if err != nil {
			t.Fatal(err)
		}
		return config.Certificates[0]
	}
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	server := issue("proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth)
	local := issue("internal", installationProxyInternalURI, x509.ExtKeyUsageClientAuth)
	api := issue("to-api", installationProxyAPIURI, x509.ExtKeyUsageClientAuth)
	wal := ownerhttp.Config{Origin: installationProxyWALOrigin + ":443", PeerURI: installationProxyServerURI, ClientCertificate: local, RootCAs: roots}
	projection := wal
	projection.Origin = installationProxyPolicyOrigin + ":443"
	candidate := ownerhttp.Config{Origin: installationProjectionOrigin, PeerURI: installationAPIServerURI, ClientCertificate: api, RootCAs: roots}
	verify := func(proof, runtime ownerhttp.Config) error {
		ids := []vaultRouteIdentity{
			{&server, x509.ExtKeyUsageServerAuth},
			{&wal.ClientCertificate, x509.ExtKeyUsageClientAuth},
			{&proof.ClientCertificate, x509.ExtKeyUsageClientAuth},
			{&candidate.ClientCertificate, x509.ExtKeyUsageClientAuth},
			{&runtime.ClientCertificate, x509.ExtKeyUsageClientAuth},
		}
		peers := []string{installationAPIProxyURI, installationProxyInternalURI, wal.PeerURI, proof.PeerURI, candidate.PeerURI}
		return componentRouteIdentities(peers, ids, wal, proof, candidate, runtime)
	}
	if err := verify(projection, candidate); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ownerhttp.Config){
		"other key for same caller": func(p *ownerhttp.Config) {
			p.ClientCertificate = issue("other", installationProxyInternalURI, x509.ExtKeyUsageClientAuth)
		},
		"different root":   func(p *ownerhttp.Config) { p.RootCAs = x509.NewCertPool() },
		"different peer":   func(p *ownerhttp.Config) { p.PeerURI = installationAPIServerURI },
		"different origin": func(p *ownerhttp.Config) { p.Origin = "https://unrelated.test" },
		"different port":   func(p *ownerhttp.Config) { p.Origin = installationProxyPolicyOrigin + ":444" },
		"wrong usage": func(p *ownerhttp.Config) {
			p.ClientCertificate = issue("wrong-usage", installationProxyInternalURI, x509.ExtKeyUsageServerAuth)
		},
		"wrong destination": func(p *ownerhttp.Config) { p.ClientCertificate = api },
		"nil certificate":   func(p *ownerhttp.Config) { p.ClientCertificate = tls.Certificate{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := projection
			change(&changed)
			if err := verify(changed, candidate); err == nil {
				t.Fatal("accepted an unrelated proxy identity")
			}
		})
	}
	changed := candidate
	changed.Origin = "https://unknown.test"
	if err := verify(projection, changed); err == nil {
		t.Fatal("accepted runtime outside the pinned API")
	}
	if err := componentRouteIdentities([]string{installationAPIProxyURI, installationAPIProxyURI},
		[]vaultRouteIdentity{{&local, x509.ExtKeyUsageClientAuth}}, wal); err == nil {
		t.Fatal("dropped duplicate external peers")
	}
	if err := separateVaultRouteIdentities(nil, []vaultRouteIdentity{{&local, x509.ExtKeyUsageClientAuth}, {&local, x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("standalone roles must remain separate")
	}
}

func TestInstalledACLClientCanShareOnlyTheProxyWALAndFence(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	pair := effectTestCertificate(t, dir, ca, key, "acl", installationACLProxyURI, x509.ExtKeyUsageClientAuth, 2)
	wal := ReadOwner{Origin: installationProxyWALOrigin, PeerURI: installationProxyServerURI, TLS: pair}
	fence := wal
	fence.Origin = installationProxyFenceOrigin + ":443"
	a, err := loadWorkloadOwnerTransport(wal, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadWorkloadOwnerTransport(fence, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	verify := func() error {
		return componentRouteIdentities([]string{a.PeerURI, b.PeerURI},
			[]vaultRouteIdentity{{&a.ClientCertificate, x509.ExtKeyUsageClientAuth}, {&b.ClientCertificate, x509.ExtKeyUsageClientAuth}}, a, b)
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	b.Origin = installationProxyGuardOrigin
	if err := verify(); err == nil {
		t.Fatal("accepted ACL client for the workload guard")
	}
}
