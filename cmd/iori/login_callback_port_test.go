// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthLoginCallbackPortRequiresNoBrowserAndValidPort(t *testing.T) {
	for _, tail := range [][]string{
		{"--callback-port", "48123"},
		{"--no-browser", "--callback-port"},
		{"--no-browser", "--callback-port", "0"},
		{"--no-browser", "--callback-port", "-1"},
		{"--no-browser", "--callback-port", "65536"},
		{"--no-browser", "--callback-port", "0x1234"},
		{"--no-browser", "--callback-port", "05432"},
		{"--no-browser", "--callback-port", "127.0.0.1:48123"},
	} {
		if _, err := parseCommand(append([]string{"auth", "login"}, tail...)); err == nil {
			t.Errorf("accepted invalid callback port arguments %q", tail)
		}
	}
	for _, port := range []string{"1", "65535"} {
		cmd, err := parseCommand([]string{"auth", "login", "--callback-port", port, "--no-browser"})
		if err != nil || strconv.FormatUint(uint64(cmd.login.callbackPort), 10) != port {
			t.Errorf("rejected valid callback port %s", port)
		}
	}
	cmd, err := parseCommand([]string{"auth", "login", "--no-browser"})
	if err != nil || cmd.login.callbackPort != 0 {
		t.Fatal("the default callback no longer selects an available port")
	}
}

func TestAuthLoginFixedCallbackPortCompletesAllLoginModes(t *testing.T) {
	for _, mode := range []string{"primary", "vault", "registration"} {
		t.Run(mode, func(t *testing.T) {
			testAuthLoginFixedCallbackPort(t, mode)
		})
	}
}

func testAuthLoginFixedCallbackPort(t *testing.T, mode string) {
	t.Helper()
	fixture := configureVaultWriteCLI(t, protectedFixtureDir(t), func(w http.ResponseWriter, _ *http.Request) {
		t.Error("login reached the Iori API instead of the configured portal")
		w.WriteHeader(http.StatusBadRequest)
	})
	if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	const profileName = "fixture"
	config, err := profilePath(profileName)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := loadProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	primary.PortalURL = "https://primary-portal.invalid"
	audience, clientID := primary.Audience, primary.PortalClientID
	pathForMode := credentialPath
	switch mode {
	case "vault":
		audience, clientID = "vault-fixture", "vault-cli-fixture"
		pathForMode = vaultCredentialPath
	case "registration":
		audience, clientID = primary.Issuer, "registration-cli-fixture"
		pathForMode = registrationCredentialPath
	}
	expectedPath, err := pathForMode(profileName)
	if err != nil {
		t.Fatal(err)
	}
	token := signedFixtureForAudience(t, fixture.private, "fixture-user", clientID, audience)
	var claims struct{ Exp int64 }
	encoded := strings.Split(token, ".")[1]
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(decoded, &claims) != nil {
		t.Fatal("invalid fixture credential claims")
	}
	expires := time.Unix(claims.Exp, 0).UTC()
	const sessionID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const code = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
	started := make(chan loginStart, 1)
	var expectedChallenge atomic.Value
	var redemptions atomic.Int32
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" {
			t.Error("expected a login portal POST without an existing credential")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case portalSessions:
			var request loginStart
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.ACR != "2" || request.APIOrigin != primary.APIURL {
				t.Error("login did not preserve the required profile and assurance level")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			expectedChallenge.Store(request.CodeChallenge)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(loginSession{
				SessionID: sessionID, VerificationURL: "https://" + r.Host + portalSessions + "/" + sessionID,
				UserCode: "ABCD-2345", ExpiresAt: expires.Format(time.RFC3339),
			})
			started <- request
		case portalSessions + "/" + sessionID + ":redeem":
			redemptions.Add(1)
			var request loginRedeem
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Code != code {
				t.Error("sole redemption did not carry the callback code")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256([]byte(request.CodeVerifier))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != expectedChallenge.Load() {
				t.Error("redemption did not prove the original S256 challenge")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(loginReceipt{AccessToken: token, ExpiresAt: expires.Format(time.RFC3339)})
		default:
			t.Error("unexpected trusted portal path")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(portal.Close)
	switch mode {
	case "primary":
		primary.PortalURL = portal.URL
	case "vault":
		primary.Vault = &vaultProfile{PortalURL: portal.URL, Audience: audience, PortalClientID: clientID}
	case "registration":
		primary.Registration = &registrationProfile{PortalURL: portal.URL, PortalClientID: clientID}
	}
	writeFixture(t, primary.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: portal.Certificate().Raw}))
	raw, err := json.Marshal(primary)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, config, raw)
	if mode != "primary" {
		primaryPath, err := credentialPath(profileName)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := primary.verifier()
		if err != nil {
			t.Fatal(err)
		}
		verified, err := verifier.Verify(fixture.token)
		if err != nil {
			t.Fatal(err)
		}
		original := storedCredential{APIOrigin: primary.APIURL, PortalOrigin: primary.PortalURL, AccessToken: fixture.token,
			SubjectID: verified.Credential.SubjectID, ClientID: verified.Credential.ClientID, ExpiresAt: verified.ExpiresAt}
		if got := writeLoginCredential(io.Discard, io.Discard, profileName, primaryPath, original); got != 0 {
			t.Fatal("could not prepare the primary browser credential")
		}
	}

	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reserved.Close() })
	port := strconv.Itoa(reserved.Addr().(*net.TCPAddr).Port)
	args := []string{"auth", "login", "--profile", profileName, "--acr", "2", "--no-browser", "--callback-port", port}
	if mode != "primary" {
		args = append(args, "--"+mode)
	}
	var stdout, stderr bytes.Buffer
	if got := run(t.Context(), args, &stdout, &stderr); got == 0 || len(started) != 0 ||
		!strings.Contains(stderr.String(), "cannot open the Iori login loopback listener") {
		t.Fatal("an occupied callback port did not stop before creating a portal session")
	}
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan int, 1)
	go func() { finished <- run(ctx, args, &stdout, &stderr) }()
	var request loginStart
	select {
	case request = <-started:
	case got := <-finished:
		t.Fatalf("login stopped before creating the portal session, exit %d", got)
	case <-time.After(5 * time.Second):
		t.Fatal("fixed port login did not create the portal session")
	}
	callback, err := url.Parse(request.Callback)
	if err != nil || callback.Scheme != "http" || callback.Host != "127.0.0.1:"+port ||
		!strings.HasPrefix(callback.Path, "/iori-cli/") || !validLoginToken(strings.TrimPrefix(callback.Path, "/iori-cli/")) ||
		!validLoginToken(request.State) {
		t.Fatal("fixed port login did not use the exact IPv4 loopback callback and nonce")
	}
	remote := &http.Client{Timeout: 3 * time.Second}
	callback.RawQuery = url.Values{"code": {code}, "state": {"incorrect"}}.Encode()
	assertLoginCallback(t, remote, callback.String(), http.StatusNotFound)
	callback.RawQuery = url.Values{"code": {code}, "state": {request.State}}.Encode()
	assertLoginCallback(t, remote, callback.String(), http.StatusOK)
	select {
	case got := <-finished:
		if got != 0 || redemptions.Load() != 1 {
			t.Fatalf("fixed port login exited %d and redeemed %d times", got, redemptions.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not complete its approved exchange")
	}
	visible := stdout.String() + stderr.String()
	if strings.Contains(visible, token) || strings.Contains(visible, code) || strings.Contains(visible, request.State) ||
		strings.Contains(visible, request.Callback) || strings.Contains(visible, request.CodeChallenge) {
		t.Fatal("fixed port login printed a credential or callback proof")
	}
	var saved storedCredential
	raw, err = os.ReadFile(expectedPath)
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.AccessToken != token ||
		saved.PortalOrigin != portal.URL || saved.SubjectID != "user:fixture-user" || saved.ClientID != clientID {
		t.Fatal("fixed port login did not store the verified credential in the intended profile slot")
	}
}
