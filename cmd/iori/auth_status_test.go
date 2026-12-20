// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const authStatusFixtureProfile = "auth-fixture"

func TestAuthStatusVerifiedBrowserSessions(t *testing.T) {
	fixture := configureAuthStatus(t)
	primary := fixture.profile
	registration, err := primary.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	vault, err := primary.vaultLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	registrationPath, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	vaultPath, err := vaultCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}

	primaryToken := fixture.save(t, primaryPath, primary, "same-user", "same-account", "1", primary.Audience, fixture.expires)
	registrationToken := fixture.save(t, registrationPath, registration, "same-user", "same-account", "2", registration.Audience, fixture.expires)
	vaultToken := fixture.save(t, vaultPath, vault, "same-user", "same-account", "3", vault.Audience, fixture.expires)
	output, diagnostics, exit := executeAuthStatus(t, "json")
	if exit != 0 || diagnostics != "" {
		t.Fatalf("auth status failed with code %d: %s", exit, diagnostics)
	}
	result := decodeAuthStatus(t, output)
	if result.Profile != authStatusFixtureProfile || result.Verification != "local" || result.Hint != "" {
		t.Fatalf("unexpected auth status header: %s", output)
	}
	for _, item := range []struct {
		status authSessionStatus
		acr    string
	}{{result.Iori, "1"}, {result.Registration, "2"}, {result.Vault, "3"}} {
		if item.status.Source != "browser" || item.status.State != "verified" || item.status.SubjectID != "user:same-user" ||
			item.status.ExpiresAt == nil || !item.status.ExpiresAt.Equal(fixture.expires) || item.status.ExpiresAt.Location() != time.UTC || item.status.ACR != item.acr {
			t.Fatalf("unexpected verified session: %+v", item.status)
		}
	}
	for _, secret := range []string{primaryToken, registrationToken, vaultToken, primaryPath, registrationPath, vaultPath, "same-account"} {
		if strings.Contains(output+diagnostics, secret) {
			t.Fatal("auth status exposed credential material")
		}
	}
	for _, tc := range []struct {
		name, subject, account, acr, state string
		audience                           any
		expires                            time.Time
	}{
		{"other user", "another-user", "same-account", "2", "subject-mismatch", registration.Audience, fixture.expires},
		{"other account", "same-user", "another-account", "2", "account-mismatch", registration.Audience, fixture.expires},
		{"account missing", "same-user", "", "2", "account-unverified", registration.Audience, fixture.expires},
		{"low ACR", "same-user", "same-account", "1", "unverified", registration.Audience, fixture.expires},
		{"multiple audiences", "same-user", "same-account", "2", "unverified", []string{registration.Audience, primary.Audience}, fixture.expires},
		{"expired", "same-user", "same-account", "2", "unverified", registration.Audience, fixture.now.Add(-time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.save(t, registrationPath, registration, tc.subject, tc.account, tc.acr, tc.audience, tc.expires)
			output, _, exit := executeAuthStatus(t, "json")
			status := decodeAuthStatus(t, output).Registration
			if exit != 0 || status.State != tc.state || status.SubjectID != "" || status.ExpiresAt != nil || status.ACR != "" {
				t.Fatalf("optional registration state with code %d: %+v", exit, status)
			}
		})
	}
	fixture.save(t, vaultPath, vault, "another-user", "same-account", "3", vault.Audience, fixture.expires)
	output, _, exit = executeAuthStatus(t, "json")
	if status := decodeAuthStatus(t, output).Vault; exit != 0 || status.State != "subject-mismatch" || status.SubjectID != "" {
		t.Fatalf("wrong Vault subject with code %d: %+v", exit, status)
	}
}

func TestAuthStatusWithoutBrowserLogin(t *testing.T) {
	fixture := configureAuthStatus(t)
	output, diagnostics, exit := executeAuthStatus(t, "table")
	if exit != 3 || !strings.Contains(diagnostics, "iori auth login --profile "+authStatusFixtureProfile) ||
		!strings.Contains(output, "LOCAL STATUS") || !strings.Contains(output, "not-signed-in") || !strings.Contains(output, "browser-login-required") {
		t.Fatalf("unexpected missing login status with code %d\n%s\n%s", exit, output, diagnostics)
	}
	path, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	fixture.save(t, path, fixture.profile, "same-user", "", "2", fixture.profile.Audience, fixture.now.Add(-time.Second))
	output, diagnostics, exit = executeAuthStatus(t, "json")
	status := decodeAuthStatus(t, output)
	if exit != 3 || diagnostics != "" || status.Hint == "" || status.Iori.State != "unverified" || status.Iori.SubjectID != "" || status.Iori.ExpiresAt != nil {
		t.Fatalf("unexpected stale browser status with code %d: %s", exit, output)
	}
}

func TestAuthStatusBrowserLoginHints(t *testing.T) {
	fixture := configureAuthStatus(t)
	primaryPath, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	fixture.save(t, primaryPath, fixture.profile, "same-user", "same-account", "2", fixture.profile.Audience, fixture.expires)
	registration, err := fixture.profile.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	registrationPath, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := fixture.profile.vaultLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	vaultPath, err := vaultCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}

	checkHints := func(registrationState, vaultState string) {
		t.Helper()
		output, diagnostics, exit := executeAuthStatus(t, "table")
		if exit != 0 || !strings.Contains(output, registrationState) || !strings.Contains(output, vaultState) ||
			(registrationState == "not-signed-in" && strings.Count(diagnostics, "has no active login") != 2) ||
			(registrationState == "subject-mismatch" && !strings.Contains(diagnostics, "Registration is signed in as a different Kaname user")) ||
			(vaultState == "account-mismatch" && !strings.Contains(diagnostics, "Vault uses a different account")) ||
			!strings.Contains(diagnostics, "iori auth login --registration --acr 2 --profile "+authStatusFixtureProfile) ||
			!strings.Contains(diagnostics, "iori auth login --vault --acr 2 --profile "+authStatusFixtureProfile) ||
			strings.Contains(output+diagnostics, "another-user") || strings.Contains(output+diagnostics, "another-account") {
			t.Fatalf("unexpected browser login guidance with code %d\n%s\n%s", exit, output, diagnostics)
		}
		output, diagnostics, exit = executeAuthStatus(t, "json")
		result := decodeAuthStatus(t, output)
		if exit != 0 || diagnostics != "" || result.Hint != "" || result.Registration.State != registrationState || result.Vault.State != vaultState {
			t.Fatalf("unexpected JSON status with code %d\n%s\n%s", exit, output, diagnostics)
		}
	}
	checkHints("not-signed-in", "not-signed-in")
	fixture.save(t, registrationPath, registration, "another-user", "same-account", "2", registration.Audience, fixture.expires)
	fixture.save(t, vaultPath, vault, "same-user", "another-account", "2", vault.Audience, fixture.expires)
	checkHints("subject-mismatch", "account-mismatch")

	fixture.profile.Registration = nil
	path, err := profilePath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(fixture.profile)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
	output, diagnostics, exit := executeAuthStatus(t, "table")
	if exit != 0 || !strings.Contains(output, "not-configured") || strings.Contains(diagnostics, "--registration") || !strings.Contains(diagnostics, "--vault") {
		t.Fatalf("unexpected guidance with registration unconfigured, code %d\n%s\n%s", exit, output, diagnostics)
	}

	t.Setenv(vaultAudienceEnv, vault.Audience)
	output, diagnostics, exit = executeAuthStatus(t, "table")
	if exit != 0 || !strings.Contains(output, "invalid-configuration") || diagnostics != "" {
		t.Fatalf("unexpected guidance in Vault file mode, code %d\n%s\n%s", exit, output, diagnostics)
	}
}

func TestAuthStatusFileCredentials(t *testing.T) {
	fixture := configureAuthStatus(t)
	primaryPath, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	primaryToken := fixture.token(t, fixture.profile, "same-user", "", "2", fixture.profile.Audience, fixture.expires)
	if err := trustedfile.WritePrivate(primaryPath, []byte(primaryToken)); err != nil {
		t.Fatal(err)
	}
	output, _, exit := executeAuthStatus(t, "json")
	result := decodeAuthStatus(t, output)
	if exit != 0 || result.Iori.Source != "profile-token" || result.Iori.State != "verified" || result.Registration.State != "browser-login-required" || result.Vault.State != "browser-login-required" {
		t.Fatalf("legacy token status with code %d: %s", exit, output)
	}

	const vaultAudience, vaultClient = "vault-fixture", "file-vault-client"
	vault := fixture.profile
	vault.PortalClientID = vaultClient
	vaultToken := fixture.token(t, vault, "same-user", "", "3", vaultAudience, fixture.expires)
	vaultPath := filepath.Join(fixture.dir, "vault-token")
	writeFixture(t, vaultPath, []byte(vaultToken+"\n"))
	t.Setenv("IORI_TOKEN_FILE", primaryPath)
	t.Setenv(vaultTokenFileEnv, vaultPath)
	t.Setenv(vaultAudienceEnv, vaultAudience)
	t.Setenv(vaultClientIDEnv, vaultClient)
	output, diagnostics, exit := executeAuthStatus(t, "json")
	result = decodeAuthStatus(t, output)
	if exit != 0 || diagnostics != "" || result.Iori.Source != "file" || result.Iori.State != "verified" || result.Iori.SubjectID != "user:same-user" ||
		result.Registration.State != "disabled-in-file-mode" || result.Vault.Source != "file" || result.Vault.State != "verified" || result.Vault.ACR != "3" {
		t.Fatalf("file credential status with code %d: %s", exit, output)
	}
	for _, secret := range []string{primaryToken, vaultToken, primaryPath, vaultPath} {
		if strings.Contains(output+diagnostics, secret) {
			t.Fatal("file status exposed credential material")
		}
	}
	t.Setenv("IORI_TOKEN_FILE", filepath.Join(fixture.dir, "missing-token"))
	output, _, exit = executeAuthStatus(t, "json")
	result = decodeAuthStatus(t, output)
	if exit != 3 || result.Iori.Source != "file" || result.Iori.State != "unverified" || result.Vault.State != "primary-login-required" ||
		result.Vault.SubjectID != "" || strings.Contains(result.Hint, "auth login") {
		t.Fatalf("unavailable file credential status with code %d: %s", exit, output)
	}
}

func executeAuthStatus(t *testing.T, format string) (string, string, int) {
	t.Helper()
	var output, diagnostics bytes.Buffer
	code := runAuthStatus(t.Context(), command{profile: authStatusFixtureProfile, output: format}, &output, &diagnostics)
	return output.String(), diagnostics.String(), code
}

func decodeAuthStatus(t *testing.T, raw string) authStatusResult {
	t.Helper()
	var result authStatusResult
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatalf("decode auth status: %v", err)
	}
	return result
}

type authStatusFixture struct {
	profile      profile
	dir          string
	private      ed25519.PrivateKey
	now, expires time.Time
}

func configureAuthStatus(t *testing.T) authStatusFixture {
	t.Helper()
	dir := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	for _, variable := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(variable, "")
		if err := os.Unsetenv(variable); err != nil {
			t.Fatal(err)
		}
	}
	path, err := profilePath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(filepath.Dir(path), "kaname.pem")
	writeFixture(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key}))
	configured := profile{
		APIURL: "https://iori.invalid", PortalURL: "https://login.iori.invalid", Issuer: "https://kaname.invalid",
		Audience: "https://iori.invalid", PortalClientID: "iori-browser",
		Keys:         []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: keyPath}},
		Registration: &registrationProfile{PortalURL: "https://registration.iori.invalid", PortalClientID: "iori-registration"},
		Vault:        &vaultProfile{PortalURL: "https://vault.iori.invalid", Audience: "https://vault.invalid", PortalClientID: "iori-vault"},
	}
	raw, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
	now := time.Now().UTC().Truncate(time.Second)
	return authStatusFixture{profile: configured, dir: dir, private: private, now: now, expires: now.Add(time.Minute)}
}

func (f authStatusFixture) save(t *testing.T, path string, p profile, subject, account, acr string, audience any, expiry time.Time) string {
	t.Helper()
	token := f.token(t, p, subject, account, acr, audience, expiry)
	raw, err := json.Marshal(storedCredential{
		APIOrigin: p.APIURL, PortalOrigin: p.PortalURL, AccessToken: token,
		SubjectID: "user:" + subject, ClientID: p.PortalClientID, ExpiresAt: expiry,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := trustedfile.WritePrivate(path, raw); err != nil {
		t.Fatal(err)
	}
	return token
}

func (f authStatusFixture) token(t *testing.T, p profile, subject, account, acr string, audience any, expiry time.Time) string {
	t.Helper()
	token := signRegistrationFixture(t, f.private, p.Issuer, subject, p.PortalClientID, acr, audience, f.now.Add(-time.Minute), expiry)
	if account == "" {
		return token
	}
	parts := strings.Split(token, ".")
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(claims, &values); err != nil {
		t.Fatal(err)
	}
	values["kaname_active_account"], err = json.Marshal(account)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	input := parts[0] + "." + base64.RawURLEncoding.EncodeToString(claims)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.private, []byte(input)))
}

func TestAuthStatusShowsVerifiedAccountsForTheSameSubject(t *testing.T) {
	fixture := configureAuthStatus(t)
	primary, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := fixture.profile.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	path, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	const first, second = "acc00000000000000001", "acc00000000000000002"
	fixture.save(t, primary, fixture.profile, "same-user", first, "2", fixture.profile.Audience, fixture.expires)
	fixture.save(t, path, registration, "same-user", second, "2", registration.Audience, fixture.expires)
	raw, _, exit := executeAuthStatus(t, "json")
	result := decodeAuthStatus(t, raw)
	if exit != 0 || result.Iori.AccountID != first || result.Registration.State != "account-mismatch" ||
		result.Registration.AccountID != second || result.Registration.SubjectID != "" || !strings.Contains(raw, `"accountId"`) {
		t.Fatal("status should identify the two verified accounts without reporting a matching session")
	}
	table, _, exit := executeAuthStatus(t, "table")
	if exit != 0 || !strings.Contains(table, "ACCOUNT") || !strings.Contains(table, first) || !strings.Contains(table, second) {
		t.Fatal("the account mismatch cannot be diagnosed in the table")
	}
	fixture.save(t, path, registration, "other-user", second, "2", registration.Audience, fixture.expires)
	for _, format := range []string{"json", "table"} {
		out, diag, exit := executeAuthStatus(t, format)
		if exit != 0 || !strings.Contains(out, "subject-mismatch") || strings.Contains(out+diag, second) {
			t.Fatal("status disclosed another user's account")
		}
	}
}
