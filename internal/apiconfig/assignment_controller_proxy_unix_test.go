//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestAssignmentControllerOnlySharesExactInstalledProxyProfile(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	shared := effectTestCertificate(t, dir, ca, caKey, "controller-proxy", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 2)
	otherLeaf := effectTestCertificate(t, dir, ca, caKey, "alternate-controller-proxy", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 3)
	otherCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	status := assignmentInstallationStatus{
		Observer: ReadOwner{Origin: installationProxyObserverOrigin, PeerURI: installationProxyServerURI, TLS: shared},
		Readback: ReadOwner{Origin: installationProxyReadbackOrigin + ":443", PeerURI: installationProxyServerURI, TLS: shared},
	}
	newClaims := func() *controllerEndpointClaims {
		return &controllerEndpointClaims{origins: make(map[string]bool), identities: make(map[string]bool), installed: true}
	}
	claims := newClaims()
	if _, _, err := status.loadTransports(time.Second, claims); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{installationProxyWALOrigin, installationProxyPolicyOrigin} {
		transport, pin, err := loadControllerEndpoint(ReadOwner{Origin: origin, PeerURI: installationProxyServerURI, TLS: shared}, time.Second)
		if err != nil || !claims.claimProxyEndpoint(pin, transport, origin) {
			t.Fatalf("installed proxy role at %s could not share controller TLS: %v", origin, err)
		}
		if claims.claimProxyEndpoint(pin, transport, origin) {
			t.Fatalf("claimed the same endpoint twice: %s", origin)
		}
	}
	for name, edit := range map[string]func(*ReadOwner){
		"another origin": func(p *ReadOwner) { p.Origin = "https://other.example" },
		"another role":   func(p *ReadOwner) { p.Origin = installationProxyPolicyOrigin },
		"another peer":   func(p *ReadOwner) { p.PeerURI = "spiffe://other.example/server" },
		"another leaf":   func(p *ReadOwner) { p.TLS = otherLeaf },
		"different trust": func(p *ReadOwner) {
			p.TLS.CAFile = otherCA
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := status
			edit(&changed.Readback)
			if _, _, err := changed.loadTransports(time.Second, newClaims()); err == nil {
				t.Fatal("shared controller TLS accepted outside its installed proxy profile")
			}
		})
	}
	claims = newClaims()
	claims.installed = false
	if _, _, err := status.loadTransports(time.Second, claims); err == nil {
		t.Fatal("standalone controller profile accepted two endpoints sharing an mTLS identity")
	}
}
