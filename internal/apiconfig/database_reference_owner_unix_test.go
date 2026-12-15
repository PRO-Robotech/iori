//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestDatabaseReferencePlanUsesPublishedOrderCoordinates(t *testing.T) {
	cfg := databaseReferenceTestConfig(t)
	plan, err := cfg.plan()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := plan.registry.ExpectedBinding(dborderowner.Key{Scope: plan.registry.Scope, RequestID: cfg.Orders[0].RequestID})
	if err != nil {
		t.Fatal(err)
	}
	entry := plan.enrollments[0]
	selector := plan.declarations[0]
	pin := plan.fences[0]
	if entry.Read.Scope != plan.registry.Scope || entry.Read.Vault != plan.registry.Vault || entry.Read.Version != binding.Reference.Version ||
		entry.Read.Path != strings.Replace(binding.Reference.Path, "/data/", "/subkeys/", 1) || entry.Role != cfg.Orders[0].Role ||
		entry.Policy != cfg.Orders[0].Policy || selector.SourceID != binding.SourceID || selector.Version != binding.LogicalVersion ||
		selector.ComponentID != "backend" || selector.EnvName != "DATABASE_URL" || selector.Key != "dsn" || pin.Enrollment != entry ||
		pin.PolicyVersion != 0 || pin.PolicyExpiresAt.Format(time.RFC3339Nano) != cfg.Orders[0].PolicyExpiresAt ||
		pin.TokenExplicitMaxTTL != 15*time.Second || plan.tokenTTL != 15*time.Second {
		t.Fatal("declaration or OpenBao enrollment does not match the exact installed order")
	}
}

func TestDatabaseReferencePlanRejectsAmbiguousEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*databaseReferenceConfiguration)
	}{
		{"wildcard request ID", func(c *databaseReferenceConfiguration) { c.Orders[0].RequestID = "*" }},
		{"foreign mount prefix", func(c *databaseReferenceConfiguration) { c.OpenBao.DataPathPrefix = "other/data/demo" }},
		{"invalid Environment", func(c *databaseReferenceConfiguration) { c.Address.EnvironmentID = "unknown" }},
		{"missing installed policy version", func(c *databaseReferenceConfiguration) { c.Orders[0].PolicyVersion = nil }},
		{"missing selectors", func(c *databaseReferenceConfiguration) { c.Orders[0].Selectors = nil }},
		{"duplicate order", func(c *databaseReferenceConfiguration) { c.Orders = append(c.Orders, c.Orders[0]) }},
		{"invalid policy expiry", func(c *databaseReferenceConfiguration) { c.Orders[0].PolicyExpiresAt = "tomorrow" }},
		{"missing signer key", func(c *databaseReferenceConfiguration) { c.OpenBao.LeasePublicKey = "" }},
		{"missing serving pin", func(c *databaseReferenceConfiguration) { c.OpenBao.ServerSPKISHA256 = strings.Repeat("0", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := databaseReferenceTestConfig(t)
			tc.change(&cfg)
			if _, err := cfg.plan(); err == nil {
				t.Fatal("untrusted enrollment produced a database reference plan")
			}
		})
	}
}

func TestDatabaseReferenceRequiresTheIndependentPorts(t *testing.T) {
	server, release, err := OpenDatabaseReferenceOwner(t.Context(), "/unused", DatabaseReferenceAuthorities{})
	if err == nil || server != nil || release != nil || !strings.Contains(err.Error(), "independent") {
		t.Fatal("database reference owner opened without enrolled providers")
	}
}

func TestDatabaseReferenceServingRootsPinOnlyTheInstalledLeaf(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	pinned := effectTestCertificate(t, dir, ca, key, "openbao", "spiffe://db.example/openbao", x509.ExtKeyUsageServerAuth, 2)
	substitute := effectTestCertificate(t, dir, ca, key, "substitute", "spiffe://db.example/openbao", x509.ExtKeyUsageServerAuth, 3)
	leaf := scopedOwnerTestLeaf(t, pinned)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	roots, err := databaseReferenceServingRoots(pinned.CertificateFile, pin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		t.Fatal("the exact non-CA serving leaf was not trusted directly")
	}
	if _, err := scopedOwnerTestLeaf(t, substitute).Verify(x509.VerifyOptions{Roots: roots}); err == nil {
		t.Fatal("another leaf under the same CA passed the metadata reader trust")
	}
	if _, err := databaseReferenceServingRoots(substitute.CertificateFile, pin); err == nil {
		t.Fatal("a replacement serving leaf loaded with the original SPKI")
	}
	raw, err := os.ReadFile(pinned.CertificateFile)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.crt")
	if err := os.WriteFile(bundle, append(raw, raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseReferenceServingRoots(bundle, pin); err == nil {
		t.Fatal("an extra anchor was accepted in the serving leaf file")
	}
}

func databaseReferenceTestConfig(t *testing.T) databaseReferenceConfiguration {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const raw = `{
		"version":1,
		"installationId":"install",
		"address":{"accountId":"account","projectId":"project","applicationId":"iap-00000000000000001","environmentId":"ien-00000000000000001"},
		"clusterId":"cluster",
		"namespaceUid":"cb271230-4d2b-4b52-a564-6746439e53a8",
		"timeout":"3s",
		"openBao":{"origin":"https://openbao.example","namespace":"tenants/one","kvMount":"infra/database","dataPathPrefix":"infra/database/data/account/staging"},
		"orders":[{
			"requestId":"primary",
			"role":"db-ref-role",
			"policy":"db-ref-policy",
			"policyVersion":0,
			"policyExpiresAt":"2027-01-01T00:00:00Z",
			"tokenExplicitMaxTtl":"15s",
			"selectors":[{"componentId":"backend","envName":"DATABASE_URL","key":"dsn"}]
		}]
	}`
	var cfg databaseReferenceConfiguration
	if err := decodeStrictJSON([]byte(raw), &cfg, "database reference fixture"); err != nil {
		t.Fatal(err)
	}
	cfg.OpenBao.LeasePublicKey = base64.RawURLEncoding.EncodeToString(public)
	cfg.OpenBao.ServerSPKISHA256 = strings.Repeat("1", 64)
	return cfg
}
