// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestRegistrationLoginPinsNativeAudienceAndRequiresACR2(t *testing.T) {
	cmd, err := parseCommand([]string{"auth", "login", "--registration", "--profile", "fixture", "--no-browser"})
	if err != nil || cmd.login.acr != "2" || !cmd.login.registration || !cmd.login.noBrowser {
		t.Fatalf("registration login did not select ACR2: %v", err)
	}
	for _, conflict := range [][]string{{"--vault"}, {"--acr", "1"}} {
		if _, err := parseCommand(append([]string{"auth", "login", "--registration"}, conflict...)); err == nil {
			t.Fatalf("registration login accepted %v", conflict)
		}
	}
	primary := profile{
		APIURL: "https://iori.example", PortalURL: "https://iori-login.example",
		Issuer: "https://kaname.example", Audience: "https://iori.example", PortalClientID: "primary-client",
		Registration: &registrationProfile{PortalURL: "https://iori-registration.example", PortalClientID: "registration-client"},
	}
	native, err := primary.registrationLoginProfile()
	if err != nil || native.Audience != primary.Issuer || native.APIURL != primary.APIURL ||
		native.PortalURL != primary.Registration.PortalURL || native.PortalClientID != primary.Registration.PortalClientID {
		t.Fatalf("unexpected registration profile binding: %v", err)
	}
	for _, invalid := range []func(*profile){
		func(p *profile) { p.Issuer += "/" },
		func(p *profile) { p.Audience = p.Issuer },
		func(p *profile) { p.Registration.PortalURL = p.APIURL },
		func(p *profile) { p.Registration.PortalURL = p.PortalURL },
		func(p *profile) { p.Registration.PortalClientID = p.PortalClientID },
		func(p *profile) {
			p.Vault = &vaultProfile{PortalURL: p.Registration.PortalURL, Audience: "vault", PortalClientID: "vault-client"}
		},
	} {
		candidate := primary
		candidate.Registration = new(*primary.Registration)
		invalid(&candidate)
		if _, err := candidate.registrationLoginProfile(); err == nil {
			t.Fatal("accepted overlapping or noncanonical operator registration trust")
		}
	}
}

func TestNativeRegistrationCredentialRemainsBoundToCurrentUserAndClient(t *testing.T) {
	ctx := t.Context()
	fixture := configureVaultWriteCLI(t, protectedFixtureDir(t), func(w http.ResponseWriter, r *http.Request) {
		t.Error("credential lookup reached an API")
		w.WriteHeader(http.StatusBadRequest)
	})
	path, err := profilePath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	primary, err := loadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	primary.PortalURL = "https://iori-login.invalid"
	primary.Registration = &registrationProfile{PortalURL: "https://iori-registration.invalid", PortalClientID: "registration-cli"}
	raw, err := json.Marshal(primary)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
	native, err := primary.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, err := credentialPath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	nativePath, err := registrationCredentialPath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	if primaryPath == nativePath {
		t.Fatal("registration login shares storage with the Iori credential")
	}
	fileSession, _, err := profileClient(ctx, "fixture", boundWithRegistration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fileSession.client.CloseIdleConnections)
	if fileSession.nativeRegistration == nil || fileSession.nativeRegistration.unavailable == nil {
		t.Fatal("file credentials enabled the registration lane")
	}
	if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	actor := cliintent.Actor{SubjectID: "user:fixture-user", ClientID: primary.PortalClientID}
	verifier, err := primary.verifier()
	if err != nil {
		t.Fatal(err)
	}
	writeLogin := func(path string, p profile, token, subject, client string, expiry time.Time) {
		t.Helper()
		raw, err := json.Marshal(storedCredential{
			APIOrigin: p.APIURL, PortalOrigin: p.PortalURL, AccessToken: token,
			SubjectID: "user:" + subject, ClientID: client, ExpiresAt: expiry,
		})
		if err != nil || trustedfile.WritePrivate(path, raw) != nil {
			t.Fatal("cannot save test login credential")
		}
	}
	primaryLogin, err := verifier.Verify(fixture.token)
	if err != nil {
		t.Fatal(err)
	}
	writeLogin(primaryPath, primary, fixture.token, "fixture-user", actor.ClientID, primaryLogin.ExpiresAt)
	browserSession, _, err := profileClient(ctx, "fixture", boundWithRegistration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(browserSession.client.CloseIdleConnections)
	expectedPin := cliintent.NativeRegistrationPin{Origin: primary.Issuer, ClientID: native.PortalClientID}
	if browserSession.nativeRegistration == nil || browserSession.nativeRegistration.pin != expectedPin {
		t.Fatal("browser profile did not pin the native child registration transport")
	}
	lookup, err := primary.registrationCredentialProvider("fixture", actor, verifier, native)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name, subject, client, acr string
		audience                   any
		lifespan                   time.Duration
		wantValid                  bool
	}{
		{"same user", "fixture-user", native.PortalClientID, "2", []string{native.Audience}, time.Minute, true},
		{"wrong user", "another-user", native.PortalClientID, "2", native.Audience, time.Minute, false},
		{"wrong client", "fixture-user", primary.PortalClientID, "2", native.Audience, time.Minute, false},
		{"multiple audiences", "fixture-user", native.PortalClientID, "2", []string{native.Audience, primary.Audience}, time.Minute, false},
		{"assurance level", "fixture-user", native.PortalClientID, "1", native.Audience, time.Minute, false},
		{"expired", "fixture-user", native.PortalClientID, "2", native.Audience, -time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expiry := now.Add(tc.lifespan)
			token := signRegistrationFixture(t, fixture.private, native.Issuer, tc.subject, tc.client, tc.acr, tc.audience, now.Add(-time.Minute), expiry)
			writeLogin(nativePath, native, token, tc.subject, tc.client, expiry)
			got, err := lookup(ctx)
			if tc.wantValid {
				if err != nil || got.Bearer != token || got.ClientID != native.PortalClientID {
					t.Fatalf("invalid lookup for the configured registration credential: %v", err)
				}
			} else if err == nil || got.Bearer != "" || strings.Contains(err.Error(), token) {
				t.Fatal("looked up or exposed an invalid registration credential")
			}
		})
	}
	expiry := now.Add(time.Minute)
	accountCtx := context.WithValue(ctx, registrationAccountKey{}, "reserved-account")
	spoofedAccount := signRegistrationFixture(t, fixture.private, native.Issuer, "fixture-user", native.PortalClientID,
		"2", native.Audience, now, expiry, "different-account")
	writeLogin(nativePath, native, spoofedAccount, "fixture-user", native.PortalClientID, expiry)
	if got, err := lookup(accountCtx); err == nil || got.Bearer != "" {
		t.Fatal("native registration accepted another active Account")
	}
	nativeToken := signRegistrationFixture(t, fixture.private, native.Issuer, "fixture-user", native.PortalClientID, "2", native.Audience, now, expiry)
	writeLogin(nativePath, native, nativeToken, "fixture-user", native.PortalClientID, expiry)
	other := signedFixtureForUser(t, fixture.private, "another-user")
	otherLogin, err := verifier.Verify(other)
	if err != nil {
		t.Fatal(err)
	}
	writeLogin(primaryPath, primary, other, "another-user", actor.ClientID, otherLogin.ExpiresAt)
	if got, err := lookup(ctx); err == nil || got.Bearer != "" {
		t.Fatal("registration credential survived a change in the current Iori browser user")
	}
}

func signRegistrationFixture(t *testing.T, key ed25519.PrivateKey, issuer, subject, client, acr string, audience any, issued, expiry time.Time, activeAccount ...string) string {
	t.Helper()
	values := map[string]any{
		"iss": issuer, "aud": audience, "sub": subject, "jti": "registration-test",
		"iat": issued.Unix(), "nbf": issued.Unix(), "exp": expiry.Unix(),
		"kaname_principal_type": "user", "kaname_principal_id": subject, "client_id": client,
		"acr": acr, "auth_time": issued.Unix(),
	}
	if len(activeAccount) != 0 {
		values["kaname_active_account"] = activeAccount[0]
	}
	claims, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(`{"typ":"at+jwt","alg":"EdDSA","kid":"test-key"}`)) + "." + encode(claims)
	return input + "." + encode(ed25519.Sign(key, []byte(input)))
}
