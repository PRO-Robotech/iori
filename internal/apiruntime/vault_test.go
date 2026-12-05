// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type vaultStartupOwner struct {
	vaultgrant.ModelReader
	vaultgrant.RoleReader
	access.VaultExchangeTransport
}

func vaultStartupConfig(t *testing.T) Config {
	t.Helper()
	certificate := newRuntimeCert(t, x509.ExtKeyUsageServerAuth, "")
	return Config{
		PublicKaname:    access.KanameConfig{Issuer: "https://kaname.test", Audience: "public"},
		PrivateKaname:   access.KanameConfig{Issuer: "https://kaname.test", Audience: "private"},
		ReferenceOwners: &ReferenceOwners{InstallationID: "test-installation"},
		Vault: VaultConfig{
			Transport: vaultkv.Config{
				Endpoint: vaultkv.Endpoint{Origin: "https://vault.test", JWTMount: "jwt", KVMount: "kv"},
				RootCAs:  runtimeRoots(certificate), Timeout: 3 * time.Second,
			},
			InstallationID: "test-installation", ExchangeAudience: "exchange",
			Grant: vaultgrant.GrantVerifierConfig{Issuer: "https://issuer.vault.test", Audience: "vault"},
		},
	}
}

func TestVaultStartupRequiresSeparateTrustedAuthorities(t *testing.T) {
	base := vaultStartupConfig(t)
	owner := vaultStartupOwner{}
	installed := VaultAuthorities{Model: owner, Roles: owner, Exchange: owner}
	if err := checkVaultConfig(base, installed, false); err != nil {
		t.Fatal(err)
	}
	var missing *vaultStartupOwner
	for _, test := range []struct {
		name   string
		change func(*Config, *VaultAuthorities)
		want   string
	}{
		{"missing model", func(_ *Config, a *VaultAuthorities) { a.Model = nil }, "authorities"},
		{"nil model reader pointer", func(_ *Config, a *VaultAuthorities) { a.Model = missing }, "authorities"},
		{"missing role reader", func(_ *Config, a *VaultAuthorities) { a.Roles = nil }, "authorities"},
		{"nil role reader pointer", func(_ *Config, a *VaultAuthorities) { a.Roles = missing }, "authorities"},
		{"nil exchanger pointer", func(_ *Config, a *VaultAuthorities) { a.Exchange = missing }, "authorities"},
		{"missing Vault CA", func(c *Config, _ *VaultAuthorities) { c.Vault.Transport.RootCAs = nil }, "HTTPS trust"},
		{"empty Vault CA", func(c *Config, _ *VaultAuthorities) { c.Vault.Transport.RootCAs = x509.NewCertPool() }, "HTTPS trust"},
		{"insecure endpoint", func(c *Config, _ *VaultAuthorities) { c.Vault.Transport.Origin = "http://vault.test" }, "Vault endpoint"},
		{"foreign installation", func(c *Config, _ *VaultAuthorities) { c.Vault.InstallationID = "other" }, "same installation"},
		{"shared Kaname issuer", func(c *Config, _ *VaultAuthorities) { c.Vault.Grant.Issuer = c.PublicKaname.Issuer }, "dedicated grant issuer"},
		{"exchange shares public audience", func(c *Config, _ *VaultAuthorities) { c.Vault.ExchangeAudience = c.PublicKaname.Audience }, "dedicated grant issuer"},
		{"grant shares controller audience", func(c *Config, _ *VaultAuthorities) { c.Vault.Grant.Audience = c.PrivateKaname.Audience }, "dedicated grant issuer"},
		{"exchange and grant share audience", func(c *Config, _ *VaultAuthorities) { c.Vault.Grant.Audience = c.Vault.ExchangeAudience }, "dedicated grant issuer"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, authorities := base, installed
			test.change(&cfg, &authorities)
			if err := checkVaultConfig(cfg, authorities, false); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("startup error = %v, want %s", err, test.want)
			}
		})
	}
}
