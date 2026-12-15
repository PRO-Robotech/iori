// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestProtectedVaultCLIUsesSeparateTrustedFileAndClient(t *testing.T) {
	const (
		audience = "vault-fixture"
		clientID = "fixture-vault-cli"
	)
	directory := protectedFixtureDir(t)
	var calls atomic.Int32
	headers := make(chan string, 8)
	fixture := configureVaultWriteCLI(t, directory, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		headers <- r.Header.Get("X-Iori-Vault-Authorization")
		if r.URL.RequestURI() != "/iori/v1/environments/"+writeVaultEnv+":validateSpec" ||
			r.Header.Get("Idempotency-Key") != "" {
			t.Error("unexpected spec validation request")
		}
		fmt.Fprint(w, `{"valid":true,"normalizationVersion":"1","spec":{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}}`)
	})
	specPath := filepath.Join(directory, "spec.json")
	writeFixture(t, specPath, []byte(`{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}`))
	tokenPath := filepath.Join(directory, "vault-token")
	t.Setenv("IORI_VAULT_TOKEN_FILE", tokenPath)
	t.Setenv("IORI_VAULT_AUDIENCE", audience)
	t.Setenv("IORI_VAULT_CLIENT_ID", clientID)
	args := []string{"spec", "validate", "--env", writeVaultEnv, "--spec", specPath}

	good := signedFixtureForAudience(t, fixture.private, "fixture-user", clientID, []string{audience})
	writeFixture(t, tokenPath, []byte(good+"\n"))
	var output, diagnostics bytes.Buffer
	if code := run(t.Context(), args, &output, &diagnostics); code != 0 || calls.Load() != 1 || diagnostics.Len() != 0 {
		t.Fatalf("validation failed with code %d, requests %d", code, calls.Load())
	}
	if header := <-headers; header != "Bearer "+good {
		t.Fatal("the separately verified Vault credential did not reach the configured API")
	}

	for _, tc := range []struct {
		name     string
		subject  string
		client   string
		audience any
	}{
		{name: "primary audience", subject: "fixture-user", client: clientID, audience: "iori-fixture"},
		{name: "multiple audiences", subject: "fixture-user", client: clientID, audience: []string{audience, "other"}},
		{name: "other subject", subject: "other-user", client: clientID, audience: audience},
		{name: "unregistered human client", subject: "fixture-user", client: "fixture-cli", audience: audience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := signedFixtureForAudience(t, fixture.private, tc.subject, tc.client, tc.audience)
			writeFixture(t, tokenPath, []byte(bad))
			output.Reset()
			diagnostics.Reset()
			if code := run(t.Context(), args, &output, &diagnostics); code != 3 || calls.Load() != 1 ||
				output.Len() != 0 || !strings.Contains(diagnostics.String(), "Vault credential verification failed") ||
				strings.Contains(diagnostics.String(), bad) || strings.Contains(diagnostics.String(), tokenPath) {
				t.Fatalf("unusable Vault credential did not fail locally with safe diagnostics, code %d", code)
			}
		})
	}
}

func TestProtectedVaultCLIUsesSeparateBrowserLogin(t *testing.T) {
	const audience, clientID = "openbao-fixture", "fixture-vault-cli"
	directory := protectedFixtureDir(t)
	headers := make(chan string, 8)
	fixture := configureVaultWriteCLI(t, directory, func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Get("X-Iori-Vault-Authorization")
		fmt.Fprint(w, `{"valid":true,"normalizationVersion":"1","spec":{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}}`)
	})
	if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	configPath, err := profilePath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	configured, err := loadProfile(configPath)
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan loginStart, 1)
	const sessionID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const code = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
	var receipt atomic.Pointer[loginReceipt]
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" || r.Header.Get("X-Iori-Vault-Authorization") != "" {
			t.Error("Vault login portal received an unexpected method or credential")
		}
		switch r.URL.Path {
		case portalSessions:
			var request loginStart
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.APIOrigin != configured.APIURL || request.ACR != "2" {
				t.Error("Vault portal did not receive the configured Iori API origin and requested ACR")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(loginSession{
				SessionID: sessionID, VerificationURL: "https://" + r.Host + portalSessions + "/" + sessionID,
				UserCode: "OPEN-2345", ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
			})
			started <- request
		case portalSessions + "/" + sessionID + ":redeem":
			json.NewEncoder(w).Encode(receipt.Load())
		default:
			t.Error("unexpected request to the Vault portal")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(portal.Close)
	configured.PortalURL = "https://iori-portal.invalid"
	configured.Vault = &vaultProfile{PortalURL: portal.URL, Audience: audience, PortalClientID: clientID}
	apiCA, err := os.ReadFile(configured.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	portalCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: portal.Certificate().Raw})
	writeFixture(t, configured.CAFile, append(apiCA, portalCA...))
	raw, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, configPath, raw)

	login := []string{"auth", "login", "--vault", "--profile", "fixture", "--acr", "2", "--no-browser"}
	var output, diagnostics bytes.Buffer
	if got := run(t.Context(), login, &output, &diagnostics); got != 3 || !strings.Contains(diagnostics.String(), "current Iori browser login") {
		t.Fatalf("Vault browser login started without prior Iori login, code %d", got)
	}
	primaryPath, err := credentialPath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	verification, err := configured.verifier()
	if err != nil {
		t.Fatal(err)
	}
	writePrimary := func(token string) {
		t.Helper()
		verified, err := verification.Verify(token)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(storedCredential{
			APIOrigin: configured.APIURL, PortalOrigin: configured.PortalURL, AccessToken: token,
			SubjectID: verified.Credential.SubjectID, ClientID: verified.Credential.ClientID, ExpiresAt: verified.ExpiresAt,
		})
		if err != nil || trustedfile.WritePrivate(primaryPath, raw) != nil {
			t.Fatal("cannot save the fixture Iori browser credential")
		}
	}
	writePrimary(fixture.token)

	vaultPath, err := vaultCredentialPath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	good := signedFixtureForAudience(t, fixture.private, "fixture-user", clientID, audience)
	specPath := filepath.Join(directory, "spec.json")
	writeFixture(t, specPath, []byte(`{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}`))
	args := []string{"spec", "validate", "--env", writeVaultEnv, "--spec", specPath}
	runSpec := func(wantExit int, wantHeader string) {
		t.Helper()
		var output, diagnostics bytes.Buffer
		if got := run(t.Context(), args, &output, &diagnostics); got != wantExit ||
			strings.Contains(output.String()+diagnostics.String(), good) {
			t.Fatalf("spec validation exited %d, want %d, or exposed its Vault credential", got, wantExit)
		}
		if wantExit == 0 {
			select {
			case header := <-headers:
				if header != wantHeader {
					t.Fatal("the API did not receive the expected Vault authorization")
				}
			default:
				t.Fatal("the API request was not dispatched")
			}
		} else if len(headers) != 0 {
			t.Fatal("failed Vault credential verification dispatched an API request")
		}
	}
	runSpec(0, "")

	var saved []byte
	for _, test := range []struct {
		name, token   string
		changePrimary bool
		exit          int
	}{
		{name: "same user", token: good},
		{name: "different user", token: signedFixtureForAudience(t, fixture.private, "other-user", clientID, audience), exit: 3},
		{name: "primary user changed during login", token: good, changePrimary: true, exit: 3},
		{name: "multiple audiences", token: signedFixtureForAudience(t, fixture.private, "fixture-user", clientID, []string{audience, configured.Audience}), exit: 3},
		{name: "primary token", token: fixture.token, exit: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims, err := base64.RawURLEncoding.DecodeString(strings.Split(test.token, ".")[1])
			var jwt struct{ Exp int64 }
			if err != nil || json.Unmarshal(claims, &jwt) != nil {
				t.Fatal("invalid JWT fixture")
			}
			receipt.Store(&loginReceipt{AccessToken: test.token, ExpiresAt: time.Unix(jwt.Exp, 0).UTC().Format(time.RFC3339)})
			var output, diagnostics bytes.Buffer
			finished := make(chan int, 1)
			go func() {
				finished <- run(t.Context(), login, &output, &diagnostics)
			}()
			select {
			case start := <-started:
				if test.changePrimary {
					writePrimary(signedFixtureForUser(t, fixture.private, "other-user"))
					t.Cleanup(func() { writePrimary(fixture.token) })
				}
				callback, err := url.Parse(start.Callback)
				if err != nil {
					t.Fatal(err)
				}
				callback.RawQuery = url.Values{"code": {code}, "state": {start.State}}.Encode()
				assertLoginCallback(t, &http.Client{Timeout: 3 * time.Second}, callback.String(), http.StatusOK)
			case got := <-finished:
				t.Fatalf("Vault login failed before opening the trusted portal, code %d", got)
			case <-time.After(5 * time.Second):
				t.Fatal("Vault login did not open the trusted portal")
			}
			select {
			case got := <-finished:
				if got != test.exit || strings.Contains(output.String()+diagnostics.String(), test.token) {
					t.Fatalf("Vault login exited %d, want %d, or exposed its credential", got, test.exit)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Vault login did not resolve the approved session")
			}
			raw, err := os.ReadFile(vaultPath)
			if test.exit == 0 {
				info, statErr := os.Lstat(vaultPath)
				if err != nil || statErr != nil || info.Mode().Perm() != 0600 || !bytes.Contains(raw, []byte(good)) {
					t.Fatal("Vault login did not save the original token in its private file")
				}
				saved = raw
			} else if err != nil || !bytes.Equal(raw, saved) {
				t.Fatal("rejected Vault login changed the previously approved credential")
			}
		})
	}

	runSpec(0, "Bearer "+good)
	writePrimary(signedFixtureForUser(t, fixture.private, "other-user"))
	runSpec(3, "")
	writePrimary(fixture.token)
	t.Setenv("IORI_TOKEN_FILE", fixture.tokenPath)
	runSpec(0, "")
	if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(vaultTokenFileEnv, filepath.Join(directory, "missing"))
	t.Setenv(vaultAudienceEnv, audience)
	t.Setenv(vaultClientIDEnv, clientID)
	runSpec(3, "")
}

func TestVaultLoginRequiresDistinctPortalTrust(t *testing.T) {
	configured := profile{
		APIURL: "https://api.example", PortalURL: "https://portal.example", PortalClientID: "iori-cli", Audience: "iori",
	}
	for _, test := range []struct {
		name string
		spec vaultProfile
	}{
		{name: "same normalized portal", spec: vaultProfile{"https://PORTAL.example:443/", "vault", "vault-cli"}},
		{name: "plaintext portal", spec: vaultProfile{"http://vault.example", "vault", "vault-cli"}},
		{name: "same audience", spec: vaultProfile{"https://vault.example", "iori", "vault-cli"}},
		{name: "same client", spec: vaultProfile{"https://vault.example", "vault", "iori-cli"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			configured.Vault = &test.spec
			if _, err := configured.vaultLoginProfile(); err == nil {
				t.Fatal("accepted invalid Vault portal trust")
			}
		})
	}
}
