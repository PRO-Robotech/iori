//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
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

func TestDynamicDatabaseGrantProfileRejectsMixedConfiguration(t *testing.T) {
	config := DatabaseOrderMetadataRuntime{
		PrimaryKVMount: "kv",
		ResolveScope: func(context.Context, dborderowner.Scope) (DatabaseMetadataScope, error) {
			return DatabaseMetadataScope{}, dborderowner.ErrNotFound
		},
		Registered: &DatabaseRegistrationRuntime{
			ResolveWorkload: func(context.Context, workloaddelivery.Scope) (dbordereffect.DatabaseComponentProfile, error) {
				return dbordereffect.DatabaseComponentProfile{}, dborderowner.ErrNotFound
			},
		},
	}
	config.Registry.Vault.KVMount = "database"
	if !config.validGrantProfile() {
		t.Fatal("registered dynamic profile rejected")
	}
	for _, change := range []func(*DatabaseOrderMetadataRuntime){
		func(c *DatabaseOrderMetadataRuntime) { c.Registered = nil },
		func(c *DatabaseOrderMetadataRuntime) { c.Registered.ResolveWorkload = nil },
		func(c *DatabaseOrderMetadataRuntime) {
			c.Registered.Workloads = []dbordereffect.DatabaseComponentProfile{{ComponentID: "worker"}}
		},
		func(c *DatabaseOrderMetadataRuntime) {
			c.Registered.Probe = func(context.Context, dborderowner.Scope, string) (time.Time, error) {
				return time.Now(), nil
			}
		},
		func(c *DatabaseOrderMetadataRuntime) { c.Database.DSNFile = "static-dsn" },
		func(c *DatabaseOrderMetadataRuntime) { c.Registry.Scope.Address.AccountID = "acc00000000000000001" },
		func(c *DatabaseOrderMetadataRuntime) { c.Registry.ClusterID = "static-cluster" },
		func(c *DatabaseOrderMetadataRuntime) { c.Registry.NamespaceUID = "static-namespace" },
		func(c *DatabaseOrderMetadataRuntime) { c.Registry.VaultPathPrefix = "static-prefix" },
	} {
		bad := config
		registered := *config.Registered
		bad.Registered = &registered
		change(&bad)
		if bad.validGrantProfile() {
			t.Fatal("mixed or incomplete dynamic configuration accepted")
		}
	}

	config.Registry.EnvironmentScoped = true
	if config.validGrantProfile() {
		t.Fatal("shared Environment profile accepted without its controller probe")
	}
	config.Registered.Probe = func(context.Context, dborderowner.Scope, string) (time.Time, error) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	if !config.validGrantProfile() {
		t.Fatal("shared Environment profile rejected with its controller probe")
	}
	bad := config
	bad.ResolveScope = nil
	if bad.validGrantProfile() {
		t.Fatal("shared Environment profile accepted without scoped resolution")
	}
	bad = config
	bad.Registry.Vault.Namespace = "tenant"
	if bad.validGrantProfile() {
		t.Fatal("shared Environment profile accepted a fixed Vault namespace")
	}
}

func TestDynamicDatabaseWorkloadResolutionPinsEnvironmentClusterAndVault(t *testing.T) {
	scope := metadataDispatchScope("acc00000000000000001")
	registry := dborderowner.Config{Scope: scope, ClusterID: "cluster", Vault: metadataDispatchVault()}
	request := metadataDispatchWorkload(scope)
	for _, tc := range []struct {
		name      string
		change    func(*workloaddelivery.Scope)
		wantCalls int
		wantErr   error
	}{
		{name: "current scope", wantCalls: 1},
		{name: "foreign installation", change: func(s *workloaddelivery.Scope) { s.InstallationID = "foreign" }, wantErr: dborderowner.ErrUnavailable},
		{name: "foreign account", change: func(s *workloaddelivery.Scope) { s.AccountID = "acc00000000000000002" }, wantErr: dborderowner.ErrUnavailable},
		{name: "foreign project", change: func(s *workloaddelivery.Scope) { s.ProjectID = "prj00000000000000002" }, wantErr: dborderowner.ErrUnavailable},
		{name: "foreign application", change: func(s *workloaddelivery.Scope) { s.ApplicationID = "iap-00000000000000002" }, wantErr: dborderowner.ErrUnavailable},
		{name: "foreign environment", change: func(s *workloaddelivery.Scope) { s.EnvironmentID = "ien-00000000000000002" }, wantErr: dborderowner.ErrUnavailable},
		{name: "foreign cluster", change: func(s *workloaddelivery.Scope) { s.ClusterID = "foreign" }, wantErr: dborderowner.ErrUnavailable},
		{name: "foreign Vault namespace", change: func(s *workloaddelivery.Scope) { s.VaultNamespace = "foreign" }, wantErr: dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := request
			if tc.change != nil {
				tc.change(&q.Query.Scope)
			}
			var calls int
			approve := resolveDatabaseWorkload(registry, func(_ context.Context, got workloaddelivery.Scope) (dbordereffect.DatabaseComponentProfile, error) {
				calls++
				if got != request.Query.Scope {
					t.Fatal("foreign workload selector reached the installed resolver")
				}
				return dbordereffect.DatabaseComponentProfile{}, dborderowner.ErrNotFound
			}, func(context.Context, string, string, string) (bool, error) {
				t.Fatal("absence or scope mismatch reached IAM")
				return false, nil
			})
			result, err := approve(t.Context(), q)
			if !errors.Is(err, tc.wantErr) || calls != tc.wantCalls || result.Slots != nil {
				t.Fatalf("approval=%+v, err=%v, resolver calls=%d", result, err, calls)
			}
		})
	}
}
