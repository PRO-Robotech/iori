//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	authAccountSelected = "acc00000000000000001"
	authAccountOther    = "acc00000000000000002"
)

func TestAuthStatusAccountArgumentAndHelp(t *testing.T) {
	for _, value := range []string{authAccountSelected, "account/" + authAccountSelected} {
		cmd, err := parseCommand([]string{"auth", "status", "--account", value})
		if err != nil || cmd.expectedAccount != authAccountSelected {
			t.Fatalf("auth status did not parse the expected account: %v", err)
		}
	}
	for _, args := range [][]string{
		{"--account"}, {"--account="}, {"--account", "account/"}, {"--account", "project/" + authAccountSelected},
		{"--account", authAccountSelected, "--account", authAccountSelected},
	} {
		if _, err := parseCommand(append([]string{"auth", "status"}, args...)); err == nil {
			t.Fatal("auth status accepted an invalid account flag")
		}
	}
	var out, diagnostics bytes.Buffer
	if code := run(t.Context(), []string{"auth", "status", "--help"}, &out, &diagnostics); code != 0 ||
		!strings.Contains(out.String(), "--account ACCOUNT_ID|account/ID") || !strings.Contains(out.String(), "The API checks access") {
		t.Fatalf("incomplete guidance for auth status: %s %s", &out, &diagnostics)
	}
}

func TestAuthStatusVerifiesEachAvailableAccountClaim(t *testing.T) {
	fixture := configureAuthStatus(t)
	primaryPath, registrationPath := accountTestCredentialPaths(t)
	registration, err := fixture.profile.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, primary, registration, registrationUser string
		primaryState, registrationState               string
		code                                          int
	}{
		{"both match", authAccountSelected, authAccountSelected, adminProjectUserID, "verified", "verified", 0},
		{"both are in another account", authAccountOther, authAccountOther, adminProjectUserID, "account-mismatch", "account-mismatch", 3},
		{"registration matches selected account", authAccountOther, authAccountSelected, adminProjectUserID, "account-mismatch", "verified", 3},
		{"no primary claim", "", authAccountSelected, adminProjectUserID, "account-claim-absent", "verified", 0},
		{"no registration claim", authAccountSelected, "", adminProjectUserID, "verified", "account-claim-absent", 0},
		{"different registration actor", authAccountSelected, authAccountOther, teamCLIConfirmedUser, "verified", "subject-mismatch", 0},
		{"noncanonical claim", authAccountSelected, "private-legacy-claim", adminProjectUserID, "verified", "account-mismatch", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primaryToken := fixture.save(t, primaryPath, fixture.profile, adminProjectUserID, tc.primary, "2", fixture.profile.Audience, fixture.expires)
			registrationToken := fixture.save(t, registrationPath, registration, tc.registrationUser, tc.registration, "2", registration.Audience, fixture.expires)
			var output, diagnostics bytes.Buffer
			args := []string{"auth", "status", "--profile", authStatusFixtureProfile, "--account", "account/" + authAccountSelected}
			code := run(t.Context(), append(args, "-o", "json"), &output, &diagnostics)
			result := decodeAuthStatus(t, output.String())
			if code != tc.code || diagnostics.Len() != 0 || result.ExpectedAccountID != authAccountSelected ||
				result.Iori.State != tc.primaryState || result.Registration.State != tc.registrationState {
				t.Fatalf("exit %d: %s %s", code, &output, &diagnostics)
			}
			for _, secret := range []string{primaryToken, registrationToken, "private-legacy-claim"} {
				if strings.Contains(output.String(), secret) {
					t.Fatal("account check exposed private credential material")
				}
			}
			if tc.registrationUser != adminProjectUserID && (result.Registration.SubjectID != "" ||
				result.Registration.AccountID != "" || strings.Contains(output.String(), authAccountOther)) {
				t.Fatal("account check exposed the account of a different registration user")
			}
			if tc.registrationState == "account-mismatch" && (!strings.Contains(result.Hint, "auth login --registration") ||
				!strings.Contains(result.Hint, "account/"+authAccountSelected)) {
				t.Fatal("registration mismatch omitted the account-specific recovery")
			}
			if tc.primaryState == "account-mismatch" && !strings.Contains(result.Hint, "Iori uses account/"+authAccountOther) {
				t.Fatal("selected account check did not diagnose the primary mismatch")
			}
			output.Reset()
			if code := run(t.Context(), args, &output, &diagnostics); code != tc.code ||
				!strings.Contains(output.String(), "EXPECTED ACCOUNT") || !strings.Contains(output.String(), tc.registrationState) ||
				!strings.Contains(diagnostics.String(), result.Hint) {
				t.Fatalf("account check table exit %d: %s %s", code, &output, &diagnostics)
			}
		})
	}
}

func TestTeamOperatorGrantDiagnosesTheMismatchedAccountBeforePost(t *testing.T) {
	fixture := configureAuthStatus(t)
	const app = "iap-0123456789abcdefg"
	const env = "ien-0123456789abcdefg"
	var requests atomic.Int32
	respond := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	})
	kaname, api := httptest.NewTLSServer(respond), httptest.NewTLSServer(respond)
	t.Cleanup(kaname.Close)
	t.Cleanup(api.Close)
	primary := fixture.profile
	primary.Issuer, primary.APIURL = kaname.URL, api.URL
	primary.CAFile = filepath.Join(fixture.dir, "expected-account-ca.pem")
	writeFixture(t, primary.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kaname.Certificate().Raw}))
	cfgPath, err := profilePath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(primary)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, cfgPath, raw)
	registration, err := primary.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, registrationPath := accountTestCredentialPaths(t)
	target := []string{"--account", authAccountSelected, "--project", adminProjectFixtureID, "--app", app, "--env", env, "--profile", authStatusFixtureProfile}
	for _, tc := range []struct {
		name, primary, native, nativeUser string
		want, excluded                    string
	}{
		{"Iori mismatch", authAccountOther, authAccountSelected, adminProjectUserID, "Iori uses account/" + authAccountOther, "auth login --registration"},
		{"registration mismatch", authAccountSelected, authAccountOther, adminProjectUserID, "Registration uses account/" + authAccountOther, ""},
		{"foreign registration user", authAccountSelected, authAccountOther, teamCLIConfirmedUser, "auth login --registration", authAccountOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primaryToken := fixture.save(t, primaryPath, primary, adminProjectUserID, tc.primary, "2", primary.Audience, fixture.expires)
			nativeToken := fixture.save(t, registrationPath, registration, tc.nativeUser, tc.native, "2", registration.Audience, fixture.expires)
			for _, command := range [][]string{
				{"grant", "create", "--user", teamCLIConfirmedUser, "--role", "iori.operator"},
				{"grant", "revoke", teamBinding, "--confirm", teamBinding},
			} {
				var out, diagnostics bytes.Buffer
				code := run(t.Context(), append(command, target...), &out, &diagnostics)
				text := diagnostics.String()
				if code != 3 || out.Len() != 0 || requests.Load() != 0 || !strings.Contains(text, tc.want) ||
					(tc.excluded != "" && strings.Contains(text, tc.excluded)) ||
					strings.Contains(text, primaryToken) || strings.Contains(text, nativeToken) {
					t.Fatalf("wrong credential produced exit %d, %d requests and diagnostics %s", code, requests.Load(), text)
				}
				if tc.nativeUser == adminProjectUserID && (!strings.Contains(text, "Expected account/"+authAccountSelected) ||
					!strings.Contains(text, "auth status --account account/"+authAccountSelected)) {
					t.Fatal("grant mismatch omitted the requested account and the recovery check")
				}
			}
		})
	}
}

func accountTestCredentialPaths(t *testing.T) (string, string) {
	t.Helper()
	primary, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	return primary, registration
}
