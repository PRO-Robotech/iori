//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
)

func TestOpenPublicCLILoginRequiresDurableDependencies(t *testing.T) {
	profile := &CLILoginConfig{Postgres: &CLILoginPostgres{}}
	if handler, closeLogin, err := profile.open(apiruntime.Config{}); handler != nil || closeLogin != nil || err == nil {
		t.Fatal("durable CLI profile silently selected in-memory sessions")
	}
	dir := protectedFixtureDir(t)
	sessions := bytes.Repeat([]byte{3}, 32)
	cursor := writeFile(t, dir, "cursor-key", sessions, 0600)
	cfg := Config{CLILogin: profile, CursorKeys: KeyRing{Active: "v1", Files: map[string]string{"v1": cursor}}}
	if err := cfg.checkDedicatedCLILoginKeys(map[string][]byte{"v1": sessions}); err == nil {
		t.Fatal("durable CLI accepted a key used by another API purpose")
	}
	if err := cfg.checkDedicatedCLILoginKeys(map[string][]byte{"v1": bytes.Repeat([]byte{4}, 32)}); err != nil {
		t.Fatal(err)
	}
	if handler, closeLogin, err := cfg.openDurableCLILogin(t.Context(), apiruntime.Config{}, nil, nil); handler != nil || closeLogin != nil || err == nil {
		t.Fatal("durable CLI profile opened without its WAL writer")
	}
}

func TestOpenPublicCLILoginUsesBoundKanameClients(t *testing.T) {
	const issuer = "https://kaname.test"
	const primaryID = "oic-00000000000000000"
	const vaultID = "oic-00000000000000001"
	const registrationID = "oic-00000000000000002"
	const primaryAudience = "https://iori.test"
	const vaultAudience = "https://openbao.test:8200"
	dir := protectedFixtureDir(t)
	pki := createKanamePKI(t, 312)
	newProfile := func(origin, audience, name, id string) CLILoginProfile {
		return CLILoginProfile{Origin: origin, AllowedACRs: []string{"1", "2"}, Kaname: PortalKaname{
			Origin: issuer, Issuer: issuer, Audience: audience, OAuthCAFile: pki.ca, UseIssuerJWKS: true,
			ClientIDFile:      writeFile(t, dir, name+".id", []byte(id), 0440),
			EnrollmentReceipt: writeFile(t, dir, name+".receipt", []byte(id), 0600),
			ClientSecretFile:  writeFile(t, dir, name+".secret", []byte("synthetic-"+name+"-secret\n"), 0600),
			IntrospectionURL:  "https://kaname-internal.test/internal/tokens/introspect", IAMAddress: "kaname-internal.test:9443",
			InspectionTLS: pki.identity, Timeout: Duration(time.Second),
		}}
	}
	primary := newProfile(primaryAudience, primaryAudience, "primary", primaryID)
	vault := newProfile("https://vault-login.test", vaultAudience, "vault", vaultID)
	registration := newProfile("https://registration-login.test", issuer, "registration", registrationID)
	registration.AllowedACRs = []string{"2", "3"}
	base := CLILoginConfig{Primary: primary, Vault: &vault, ConsoleEnabled: true}
	loaded := apiruntime.Config{
		PublicKaname: access.KanameConfig{Issuer: issuer, Audience: primaryAudience, PortalClientID: primaryID},
		Vault: apiruntime.VaultConfig{Protected: &apiruntime.ProtectedVaultConfig{
			Admission:      access.KanameConfig{Issuer: issuer, Audience: vaultAudience, PortalClientID: vaultID},
			ClientBindings: map[string]string{primaryID: vaultID},
		}},
	}
	for _, enableVault := range []bool{true, false} {
		cfg := base
		if !enableVault {
			cfg.Vault = nil
		}
		login, closeLogin, err := cfg.open(loaded)
		if err != nil || login == nil || closeLogin == nil {
			t.Fatalf("could not open the installed CLI login: %v", err)
		}
		if err := closeLogin(); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("protected runtime requires one system issuer without a rotation plan", func(t *testing.T) {
		systemRuntime := loaded
		systemRuntime.PublicKaname.ReadTLS = func() (access.KanameTLSMaterial, error) {
			t.Fatal("CLI login called the public API's admission material reader")
			return access.KanameTLSMaterial{}, nil
		}
		login, closeLogin, err := base.open(systemRuntime)
		if err != nil || login == nil || closeLogin == nil {
			t.Fatalf("could not open CLI login with one shared CA: %v", err)
		}
		if err := closeLogin(); err != nil {
			t.Fatal(err)
		}

		split := base
		split.Primary.Kaname.InspectionTLS = createKanamePKI(t, 313).identity
		login, closeLogin, err = split.open(loaded)
		if err != nil || login == nil || closeLogin == nil {
			t.Fatalf("separate issuers failed in the compatibility profile: %v", err)
		}
		if err := closeLogin(); err != nil {
			t.Fatal(err)
		}
		if login, closeLogin, err := split.open(systemRuntime); login != nil || closeLogin != nil || err == nil {
			t.Fatal("the protected runtime accepted separate system issuers")
		}
	})
	sameSecretDifferentFile := writeFile(t, dir, "copied.secret", []byte("synthetic-primary-secret\r\n"), 0600)
	for _, test := range []struct {
		name    string
		console bool
		status  int
	}{
		{"embedded console", true, http.StatusOK},
		{"login only", false, http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := base
			cfg.ConsoleEnabled = test.console
			cfg.Registration = &registration
			login, closeLogin, err := cfg.open(loaded)
			if err != nil || login == nil || closeLogin == nil {
				t.Fatalf("could not open primary, Vault and registration CLI login: %v", err)
			}
			t.Cleanup(func() {
				if err := closeLogin(); err != nil {
					t.Error(err)
				}
			})
			api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			bound, err := login.WithLocalReads(func(origin string) (http.RoundTripper, error) {
				if !test.console || origin != primary.Origin {
					t.Fatalf("unexpected dispatcher binding for %q", origin)
				}
				// These browser routes do not perform authenticated API reads.
				return struct{ http.RoundTripper }{}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			handler := bound.Mount(api, nil)
			for _, origin := range []struct {
				url    string
				status int
			}{{primary.Origin, test.status}, {vault.Origin, http.StatusNotFound}, {registration.Origin, http.StatusNotFound}} {
				for _, path := range []string{"/console", "/assets/revision.js"} {
					request := httptest.NewRequest(http.MethodGet, origin.url+path, nil)
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					if response.Code != origin.status {
						t.Errorf("GET %s%s returned %d, want %d", origin.url, path, response.Code, origin.status)
					}
				}
			}
		})
	}
	for _, test := range []struct {
		name   string
		mutate func(*CLILoginConfig, *apiruntime.Config)
		want   string
	}{
		{"primary audience", func(c *CLILoginConfig, _ *apiruntime.Config) { c.Primary.Kaname.Audience = vaultAudience }, "public Kaname admission"},
		{"different primary receipt", func(c *CLILoginConfig, _ *apiruntime.Config) {
			c.Primary.Kaname.EnrollmentReceipt = vault.Kaname.EnrollmentReceipt
		}, "differs from the confirmed enrollment"},
		{"public admission client", func(_ *CLILoginConfig, c *apiruntime.Config) { c.PublicKaname.PortalClientID = vaultID }, "differs from the public Kaname admission"},
		{"same origin", func(c *CLILoginConfig, _ *apiruntime.Config) { c.Vault.Origin = c.Primary.Origin }, "separate HTTPS origin"},
		{"different issuer", func(c *CLILoginConfig, _ *apiruntime.Config) { c.Vault.Kaname.Issuer = "https://other.test" }, "Vault admission"},
		{"same audience", func(c *CLILoginConfig, _ *apiruntime.Config) { c.Vault.Kaname.Audience = c.Primary.Kaname.Audience }, "Vault admission"},
		{"no protected admission", func(_ *CLILoginConfig, c *apiruntime.Config) { c.Vault.Protected = nil }, "Vault admission"},
		{"receipt pair differs from API", func(_ *CLILoginConfig, c *apiruntime.Config) { c.Vault.Protected.ClientBindings = nil }, "protected Kaname binding"},
		{"duplicate secret bytes", func(c *CLILoginConfig, _ *apiruntime.Config) {
			c.Vault.Kaname.ClientSecretFile = sameSecretDifferentFile
		}, "reuses the primary client"},
		{"registration audience", func(c *CLILoginConfig, _ *apiruntime.Config) {
			c.Registration.Kaname.Audience = vaultAudience
		}, "native Kaname audience"},
		{"registration step-up", func(c *CLILoginConfig, _ *apiruntime.Config) {
			c.Registration.AllowedACRs = []string{"1", "2"}
		}, "ACR 2 or higher"},
		{"registration duplicates Vault origin", func(c *CLILoginConfig, _ *apiruntime.Config) {
			c.Registration.Origin = c.Vault.Origin
		}, "separate HTTPS origin"},
		{"registration duplicates primary secret", func(c *CLILoginConfig, _ *apiruntime.Config) {
			c.Registration.Kaname.ClientSecretFile = sameSecretDifferentFile
		}, "dedicated confidential OAuth client"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, api, candidateVault, protected := base, loaded, vault, *loaded.Vault.Protected
			candidateRegistration := registration
			cfg.Registration = &candidateRegistration
			cfg.Vault, api.Vault.Protected = &candidateVault, &protected
			test.mutate(&cfg, &api)
			login, closeLogin, err := cfg.open(api)
			if login != nil || closeLogin != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}
