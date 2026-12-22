// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
)

func TestGatewayBrowserProfileRequiresSeparateAudienceClientAndStorage(t *testing.T) {
	const browserID = "oic-00000000000000008"
	const portalID = "oic-00000000000000001"
	valid := func() (Config, access.KanameConfig) {
		var c Config
		c.InstallationID = "iori-mvp"
		c.Runtime.Victoria = &victoriaConfig{MetricsProxy: &metricsProxyEndpoint{}}
		c.CLILogin = &CLILoginConfig{
			Primary:        CLILoginProfile{Origin: cliportal.KindBrowserAudience},
			Vault:          &CLILoginProfile{Origin: gatewayEnrollmentProfiles[2].origin},
			Registration:   &CLILoginProfile{Origin: gatewayEnrollmentProfiles[1].origin},
			Postgres:       &CLILoginPostgres{},
			GatewayBrowser: &GatewayBrowserConfig{Origin: cliportal.KindBrowserOrigin},
		}
		return c, access.KanameConfig{
			PortalClientID: portalID, Issuer: gatewayEnrollmentIssuer, Audience: cliportal.KindBrowserAudience,
			ReadTLS: func() (access.KanameTLSMaterial, error) {
				t.Fatal("binding a public record should not load TLS credentials")
				return access.KanameTLSMaterial{}, nil
			},
		}
	}
	c, public := valid()
	profile, err := c.bindBrowserProfile(public, browserID)
	if err != nil || profile.Binding.ClientID != browserID || profile.Binding.InstallationID != c.InstallationID ||
		profile.Binding.Issuer != public.Issuer || profile.Binding.Audience != public.Audience ||
		profile.Session.PortalOrigin != cliportal.KindBrowserOrigin || len(profile.Session.APIOrigins) != 1 ||
		profile.Session.APIOrigins[0] != public.Audience || public.BrowserReadClientID != "" {
		t.Fatal("incorrect public browser binding")
	}
	for _, id := range []string{"", "invalid", portalID} {
		if _, err := c.bindBrowserProfile(public, id); err == nil {
			t.Error("invalid or reused client accepted")
		}
	}
	if _, err := c.loadBrowserProfile(public); err == nil {
		t.Fatal("missing projection accepted")
	}
	for name, change := range map[string]func(*Config, *access.KanameConfig){
		"issuer":          func(_ *Config, k *access.KanameConfig) { k.Issuer = "https://other.example" },
		"audience":        func(_ *Config, k *access.KanameConfig) { k.Audience = cliportal.KindBrowserOrigin },
		"embedded":        func(c *Config, _ *access.KanameConfig) { c.CLILogin.ConsoleEnabled = true },
		"local sessions":  func(c *Config, _ *access.KanameConfig) { c.CLILogin.Postgres = nil },
		"no metrics":      func(c *Config, _ *access.KanameConfig) { c.Runtime.Victoria = nil },
		"direct metrics":  func(c *Config, _ *access.KanameConfig) { c.Runtime.Victoria.MetricsProxy = nil },
		"unbound primary": func(c *Config, _ *access.KanameConfig) { c.CLILogin.Primary.Origin = cliportal.KindBrowserOrigin },
		"vault hostname": func(c *Config, _ *access.KanameConfig) {
			c.CLILogin.Vault.Origin = cliportal.KindBrowserOrigin + ":9443"
		},
		"registration hostname": func(c *Config, _ *access.KanameConfig) { c.CLILogin.Registration.Origin = cliportal.KindBrowserOrigin },
		"service client":        func(_ *Config, k *access.KanameConfig) { k.ServiceAccountClients = map[string]string{browserID: "sa"} },
		"no live TLS":           func(_ *Config, k *access.KanameConfig) { k.ReadTLS = nil },
		"unregistered origin":   func(c *Config, _ *access.KanameConfig) { c.CLILogin.GatewayBrowser.Origin = "https://foreign.example" },
	} {
		t.Run(name, func(t *testing.T) {
			c, public := valid()
			change(&c, &public)
			if _, err := c.bindBrowserProfile(public, browserID); err == nil {
				t.Error("unsupported browser profile accepted")
			}
		})
	}
}
