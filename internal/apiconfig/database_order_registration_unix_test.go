//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

func TestDatabaseRegistrationRequiresIndependentAuthorities(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	serial := int64(1)
	cert := func(name string, usage x509.ExtKeyUsage) *tls.Config {
		serial++
		pair := effectTestCertificate(t, dir, ca, key, name, "spiffe://database.example/"+name, usage, serial)
		cfg, err := pair.Load()
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	server := cert("server", x509.ExtKeyUsageServerAuth)
	reg := kanameauthority.Peer{PeerURI: "spiffe://kaname.example/server", TLS: cert("registry", x509.ExtKeyUsageClientAuth)}
	iam := kanameauthority.Peer{PeerURI: reg.PeerURI, TLS: cert("iam", x509.ExtKeyUsageClientAuth)}
	var roster []referencemeta.DatabaseOwnerPeer
	for _, role := range []referencemeta.DatabaseOwnerRole{referencemeta.DatabaseVerifierRole, referencemeta.DatabaseDeclarationRole, referencemeta.DatabaseProvisionerRole} {
		leaf := cert(string(role), x509.ExtKeyUsageClientAuth).Certificates[0].Leaf
		roster = append(roster, referencemeta.DatabaseOwnerPeer{URI: leaf.URIs[0].String(), Role: role, SPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)})
	}
	decl, err := registeredDatabasePeers(server, reg, iam, roster)
	if err != nil || len(decl) != 1 || decl[0] != roster[1] {
		t.Fatalf("failed to bind declaration peers: %v", err)
	}
	decl[0] = referencemeta.DatabaseOwnerPeer{}
	for i := range roster {
		peers := slices.Delete(slices.Clone(roster), i, i+1)
		if _, err := registeredDatabasePeers(server, reg, iam, peers); err == nil {
			t.Fatalf("missing role %s accepted", roster[i].Role)
		}
	}
	for _, profile := range []*tls.Config{server, reg.TLS, iam.TLS} {
		for _, byKey := range []bool{false, true} {
			peers := slices.Clone(roster)
			leaf := profile.Certificates[0].Leaf
			if byKey {
				peers[1].SPKISHA256 = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			} else {
				peers[1].URI = leaf.URIs[0].String()
			}
			if _, err := registeredDatabasePeers(server, reg, iam, peers); err == nil {
				t.Fatal("reused local identity as an inbound caller")
			}
		}
	}
	for _, change := range []func([]referencemeta.DatabaseOwnerPeer){
		func(x []referencemeta.DatabaseOwnerPeer) { x[0].URI = x[1].URI },
		func(x []referencemeta.DatabaseOwnerPeer) { x[1].URI = reg.PeerURI },
		func(x []referencemeta.DatabaseOwnerPeer) { x[1].SPKISHA256 = x[2].SPKISHA256 },
		func(x []referencemeta.DatabaseOwnerPeer) { x[1].SPKISHA256 = [32]byte{} },
		func(x []referencemeta.DatabaseOwnerPeer) { x[2].Role = "unknown" },
	} {
		peers := slices.Clone(roster)
		change(peers)
		if _, err := registeredDatabasePeers(server, reg, iam, peers); err == nil {
			t.Fatal("invalid inbound roster accepted")
		}
	}
	if _, err := registeredDatabasePeers(server, reg, reg, roster); err == nil {
		t.Fatal("reused Kaname IAM and registration identities")
	}
}

func TestDatabaseGrantProfileIsUnambiguous(t *testing.T) {
	probe := func(context.Context, dborderowner.Scope, string) (time.Time, error) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	workload := func(context.Context, referencemeta.DatabaseWorkloadCheck) (dborderowner.DatabaseWorkloadApproval, error) {
		return dborderowner.DatabaseWorkloadApproval{}, dborderowner.ErrUnavailable
	}
	cfg := DatabaseOrderMetadataRuntime{PrimaryKVMount: "kv", Registered: &DatabaseRegistrationRuntime{Probe: probe, Workloads: []dbordereffect.DatabaseComponentProfile{{ComponentID: "worker"}}}}
	cfg.Registry.Vault.KVMount = "database"
	if !cfg.validGrantProfile() {
		t.Fatal("registered profile rejected")
	}
	for _, change := range []func(*DatabaseOrderMetadataRuntime){
		func(c *DatabaseOrderMetadataRuntime) { c.Registered = nil },
		func(c *DatabaseOrderMetadataRuntime) { c.Declaration = unavailableDatabaseMetadata{} },
		func(c *DatabaseOrderMetadataRuntime) { c.Workload = workload },
		func(c *DatabaseOrderMetadataRuntime) { c.PrimaryKVMount = "" },
		func(c *DatabaseOrderMetadataRuntime) { c.PrimaryKVMount = c.Registry.Vault.KVMount },
		func(c *DatabaseOrderMetadataRuntime) { c.Registered.Probe = nil },
		func(c *DatabaseOrderMetadataRuntime) { c.Registered.Workloads = nil },
	} {
		bad := cfg
		registered := *cfg.Registered
		bad.Registered = &registered
		change(&bad)
		if bad.validGrantProfile() {
			t.Fatal("mixed or partial authority accepted")
		}
	}
	cfg.Registered = nil
	cfg.PrimaryKVMount = ""
	cfg.Declaration = unavailableDatabaseMetadata{}
	if !cfg.validGrantProfile() {
		t.Fatal("separately enrolled declaration-only owner rejected")
	}
}
