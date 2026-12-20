//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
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

func TestAssignmentPreparationSharesOnlyInstalledDatabaseProxy(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	plan, authority := assignmentPlanPreparationFixture(t, cfg)
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	otherCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	leaf := func(name, uri string, serial int64) MTLS {
		return effectTestCertificate(t, dir, ca, caKey, name, uri, x509.ExtKeyUsageClientAuth, serial)
	}
	plan.PolicyOwner = ReadOwner{Origin: installationProxyPolicyOrigin, PeerURI: installationProxyServerURI,
		TLS: leaf("controller", installationControllerProxyURI, 2)}
	database := plan.PolicyOwner
	database.Origin = installationProxyDatabaseOrigin
	plan.DatabaseOwner = &database
	plan.DatabaseMounts = []string{"iori-d5-kv"}
	load := func(p assignmentWorkloadPlanPreparation, installed bool, used string) (*loadedWorkloadPlanPreparation, error) {
		claims := &controllerEndpointClaims{origins: map[string]bool{used: true}, identities: map[string]bool{}, installed: installed}
		return p.load(cfg.InstallationID, authority, cfg.Timeout.Value(), claims, func(context.Context) (string, error) {
			t.Fatal("read a tenant credential while loading database metadata")
			return "", nil
		})
	}
	prepared, err := load(plan, true, "")
	if err != nil {
		t.Fatal(err)
	}
	mount, err := prepared.assignmentDatabasePrimaryVault()
	if err != nil || mount.KVMount != "iori-d5-kv" || prepared.material.Vault.KVMount != "managed" {
		t.Fatalf("database or primary mount changed: %v", err)
	}
	if _, err := load(plan, false, ""); err == nil {
		t.Fatal("standalone endpoints shared the installed pair")
	}
	if _, err := load(plan, true, database.Origin); err == nil {
		t.Fatal("reused an already occupied listener")
	}
	for name, change := range map[string]func(*assignmentWorkloadPlanPreparation){
		"wrong policy": func(p *assignmentWorkloadPlanPreparation) { p.PolicyOwner.Origin = installationProxyWALOrigin },
		"wrong port":   func(p *assignmentWorkloadPlanPreparation) { p.DatabaseOwner.Origin = installationProxyGuardOrigin },
		"other peer":   func(p *assignmentWorkloadPlanPreparation) { p.DatabaseOwner.PeerURI = "spiffe://fixture.test/server" },
		"other leaf": func(p *assignmentWorkloadPlanPreparation) {
			p.DatabaseOwner.TLS = leaf("second", installationControllerProxyURI, 3)
		},
		"other caller": func(p *assignmentWorkloadPlanPreparation) {
			p.DatabaseOwner.TLS = leaf("client", installationAPIProxyURI, 4)
		},
		"other trust": func(p *assignmentWorkloadPlanPreparation) { p.DatabaseOwner.TLS.CAFile = otherCA },
		"same KV":     func(p *assignmentWorkloadPlanPreparation) { p.DatabaseMounts = []string{authority.IoriKVMount} },
	} {
		t.Run(name, func(t *testing.T) {
			other, owner := plan, database
			other.DatabaseOwner = &owner
			change(&other)
			if _, err := load(other, true, ""); err == nil {
				t.Fatal("shared the proxy credential outside the installed database metadata listener")
			}
		})
	}
	standalone := plan
	standalone.DatabaseOwner = &ReadOwner{Origin: "https://db.fixture.test", PeerURI: "spiffe://fixture.test/db",
		TLS: leaf("independent", "spiffe://fixture.test/db-reader", 5)}
	if _, err := load(standalone, false, ""); err != nil {
		t.Fatalf("independent database metadata authority rejected: %v", err)
	}
	embedded := cfg.AccountTemplate.Owners[0].EmbeddedWorkload
	embedded.LocalPlan = &assignmentEmbeddedLocalPlan{Preparation: &standalone}
	materials := cfg.embeddedWorkloadRegistryMaterials(embedded)
	for _, path := range []string{standalone.DatabaseOwner.TLS.KeyFile, standalone.DatabaseOwner.TLS.CertificateFile} {
		registry := registryOwnerUpstream{BearerTokenFile: path}
		if registry.validateBearerMaterial(materials...) == nil {
			t.Fatal("database metadata credentials were not reserved from the image registry")
		}
	}
}
