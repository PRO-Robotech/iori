// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

func TestAuthLoginUsesVerifiedLoopbackCredential(t *testing.T) {
	directory := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", directory)
	t.Setenv("XDG_STATE_HOME", directory)
	t.Setenv("IORI_TOKEN_FILE", "")
	if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	profiles := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profiles, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	rawToken := signedFixture(t, private)
	encodedClaims := strings.Split(rawToken, ".")[1]
	claims, err := base64.RawURLEncoding.DecodeString(encodedClaims)
	if err != nil {
		t.Fatal(err)
	}
	var tokenClaims struct{ Exp int64 }
	if err := json.Unmarshal(claims, &tokenClaims); err != nil {
		t.Fatal(err)
	}
	sessionID := strings.Repeat("A", 43)
	bridgeCode := strings.Repeat("B", 42) + "A"
	type startRequest struct{ APIOrigin, Callback, State, CodeChallenge, ACR string }
	started := make(chan startRequest, 1)
	var challenge atomic.Value
	var redeemed atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		defer r.Body.Close()
		switch r.URL.Path {
		case "/cli/v1/sessions":
			var request startRequest
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" ||
				json.NewDecoder(r.Body).Decode(&request) != nil || request.APIOrigin != "https://"+r.Host || request.ACR != "2" {
				t.Error("unexpected browser session request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			challenge.Store(request.CodeChallenge)
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"sessionId":%q,"verificationUrl":%q,"userCode":"ABCD-2345","expiresAt":%q}`,
				sessionID, "https://"+r.Host+"/cli/v1/sessions/"+sessionID, time.Now().UTC().Add(5*time.Minute+20*time.Second).Format(time.RFC3339))
			started <- request
		case "/cli/v1/sessions/" + sessionID + ":redeem":
			redeemed.Add(1)
			var request struct{ Code, CodeVerifier string }
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" ||
				json.NewDecoder(r.Body).Decode(&request) != nil || request.Code != bridgeCode {
				t.Error("unexpected one-time redemption request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256([]byte(request.CodeVerifier))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != challenge.Load() {
				t.Error("the verifier failed the original S256 challenge")
			}
			fmt.Fprintf(w, `{"accessToken":%q,"expiresAt":%q}`, rawToken, time.Unix(tokenClaims.Exp, 0).UTC().Format(time.RFC3339))
		case "/iori/v1/applications":
			if r.Header.Get("Authorization") != "Bearer "+rawToken {
				t.Error("the API did not receive the credential verified at login")
			}
			fmt.Fprint(w, `{"applications":[]}`)
		default:
			t.Error("unexpected request to trusted HTTPS endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	writeFixture(t, filepath.Join(profiles, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	configured, err := json.Marshal(profile{
		APIURL: server.URL, PortalURL: server.URL, CAFile: "ca.pem",
		Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profiles, "fixture.json"), configured)
	var out, diagnostics bytes.Buffer
	finished := make(chan int, 1)
	go func() {
		finished <- run(t.Context(), []string{"auth", "login", "--profile", "fixture", "--acr", "2", "--no-browser"}, &out, &diagnostics)
	}()
	var request startRequest
	select {
	case request = <-started:
	case code := <-finished:
		t.Fatalf("login stopped before a portal session, exit %d, diagnostics %s", code, diagnostics.String())
	case <-time.After(5 * time.Second):
		t.Fatal("login did not start a portal session")
	}
	callback, err := url.Parse(request.Callback)
	if err != nil || callback.Scheme != "http" || callback.Hostname() != "127.0.0.1" || callback.Port() == "" ||
		!strings.HasPrefix(callback.Path, "/iori-cli/") || len(request.State) != 43 || len(request.CodeChallenge) != 43 {
		t.Fatal("the portal received an invalid initial callback")
	}
	remote := &http.Client{Timeout: 3 * time.Second}
	query := url.Values{"code": {bridgeCode}, "state": {request.State}}
	incorrect := *callback
	incorrect.Path += "/extra"
	incorrect.RawQuery = query.Encode()
	assertLoginCallback(t, remote, incorrect.String(), http.StatusNotFound)
	incorrect = *callback
	query.Set("state", "unsolicited")
	incorrect.RawQuery = query.Encode()
	assertLoginCallback(t, remote, incorrect.String(), http.StatusNotFound)
	query.Set("state", request.State)
	callback.RawQuery = query.Encode()
	assertLoginCallback(t, remote, callback.String()+"&state="+request.State, http.StatusNotFound)
	assertLoginCallback(t, remote, callback.String(), http.StatusOK)
	select {
	case code := <-finished:
		visible := diagnostics.String() + out.String()
		if code != 0 || !strings.Contains(diagnostics.String(), "ABCD-2345") || !strings.Contains(diagnostics.String(), "https://") ||
			redeemed.Load() != 1 || strings.Contains(visible, rawToken) || strings.Contains(visible, bridgeCode) ||
			strings.Contains(visible, request.State) {
			t.Fatalf("login exit %d, one-time exchanges %d", code, redeemed.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not redeem the approved session")
	}
	path := filepath.Join(directory, "iori", "credentials", "fixture.token")
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("login did not create a private credential: %v", err)
	}
	raw, err := os.ReadFile(path)
	var saved storedCredential
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.SubjectID != "user:fixture-user" ||
		saved.ClientID != "fixture-cli" || saved.APIOrigin != server.URL || saved.PortalOrigin != server.URL ||
		!saved.ExpiresAt.Equal(time.Unix(tokenClaims.Exp, 0)) {
		t.Fatal("the session did not persist the verified profile and identity")
	}
	out.Reset()
	diagnostics.Reset()
	if code := run(t.Context(), []string{"app", "list", "--profile", "fixture", "--project", "project"}, &out, &diagnostics); code != 0 {
		t.Fatalf("API command exited %d, diagnostics %s", code, diagnostics.String())
	}
	if err := os.Setenv("IORI_TOKEN_FILE", filepath.Join(directory, "missing")); err != nil {
		t.Fatal(err)
	}
	if code := run(t.Context(), []string{"app", "list", "--profile", "fixture", "--project", "project"}, &out, &diagnostics); code != 3 {
		t.Fatalf("explicit token file did not take precedence, exit %d", code)
	}
	if code := run(t.Context(), []string{"auth", "login", "--profile", "fixture", "--no-browser"}, &out, &diagnostics); code != 2 {
		t.Fatalf("interactive login ran with an explicit token file, exit %d", code)
	}
}

func TestProfileSetUsesOperatorTrust(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", protectedFixtureDir(t))
	operatorDir := protectedFixtureDir(t)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(operatorDir, "kaname.pem")
	writeFixture(t, key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	operatorPath := filepath.Join(operatorDir, "operator.json")
	writeFixture(t, operatorPath, []byte(`{"issuer":"https://kaname.invalid","audience":"iori-fixture","portalClientId":"fixture-cli",`+
		`"keys":[{"id":"test-key","algorithm":"EdDSA","pemFile":"kaname.pem"}]}`))
	args := []string{"profile", "set", "demo", "--api-url", "https://API.invalid/", "--portal-url", "https://PORTAL.invalid:443"}
	var output, diagnostics bytes.Buffer
	if code := run(t.Context(), args, &output, &diagnostics); code != 2 || output.Len() != 0 {
		t.Fatalf("profile was created without an operator trust source, exit %d", code)
	}
	diagnostics.Reset()
	if code := run(t.Context(), append(args, "--trust-file", operatorPath), &output, &diagnostics); code != 0 ||
		diagnostics.Len() != 0 || !strings.Contains(output.String(), `"profile":"demo"`) {
		t.Fatalf("profile setup exited %d, diagnostics %s", code, diagnostics.String())
	}
	path, err := profilePath("demo")
	if err != nil {
		t.Fatal(err)
	}
	configured, err := loadProfile(path)
	if err != nil || configured.APIURL != "https://api.invalid" || configured.PortalURL != "https://portal.invalid" ||
		configured.Issuer != "https://kaname.invalid" || configured.Audience != "iori-fixture" ||
		len(configured.Keys) != 1 || configured.Keys[0].PEMFile != key {
		t.Fatalf("profile setup did not inherit and resolve operator trust, error %v", err)
	}
	args = []string{"profile", "set", "demo", "--api-url", "https://api.invalid", "--portal-url", "https://portal2.invalid"}
	if code := run(t.Context(), args, &output, &diagnostics); code != 0 {
		t.Fatalf("could not update a profile with existing trust, exit %d", code)
	}
	updated, err := loadProfile(path)
	if err != nil || updated.PortalURL != "https://portal2.invalid" || len(updated.Keys) != 1 || updated.Keys[0].PEMFile != key {
		t.Fatalf("profile update lost operator trust, error %v", err)
	}
	t.Run("oversized resolved profile preserves existing profile", func(t *testing.T) {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		candidate := profile{Issuer: updated.Issuer, Audience: updated.Audience, PortalClientID: updated.PortalClientID}
		for index := range 800 {
			candidate.Keys = append(candidate.Keys, ioricred.KeyConfig{
				ID: fmt.Sprintf("key-%04d", index), Algorithm: "EdDSA", PEMFile: "kaname.pem",
			})
		}
		raw, err := json.Marshal(candidate)
		if err != nil || len(raw) > ioricred.MaxProfileBytes {
			t.Fatalf("invalid operator profile fixture size %d, error %v", len(raw), err)
		}
		writeFixture(t, operatorPath, raw)
		resolved, err := loadProfile(operatorPath)
		if err != nil {
			t.Fatal(err)
		}
		expanded, err := json.Marshal(resolved)
		if err != nil || len(expanded) <= ioricred.MaxProfileBytes {
			t.Fatalf("resolved profile fixture size %d must exceed read limit, error %v", len(expanded), err)
		}
		output.Reset()
		diagnostics.Reset()
		if code := run(t.Context(), append(args, "--trust-file", operatorPath), &output, &diagnostics); code != 2 || output.Len() != 0 ||
			!strings.Contains(diagnostics.String(), "exceeds the supported size limit") {
			t.Fatalf("profile command accepted an unreadable output, exit %d", code)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("rejecting the oversized profile changed the active file, error %v", err)
		}
	})
}

func TestAuthLoginAcceptsLoopbackCallbackOnce(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	state, code := randomLoginToken(), randomLoginToken()
	address := url.URL{Scheme: "http", Host: listener.Addr().String(), Path: "/iori-cli/" + randomLoginToken()}
	prompt := loginPromptBarrier{started: make(chan struct{}), release: make(chan struct{})}
	defer close(prompt.release)
	done := make(chan struct {
		code string
		err  error
	}, 1)
	go func() {
		got, err := awaitLoginCallback(ctx, listener, address, state, loginSession{}, true, prompt)
		done <- struct {
			code string
			err  error
		}{got, err}
	}()
	select {
	case <-prompt.started:
	case <-ctx.Done():
		t.Fatal("callback listener did not start")
	}
	query := url.Values{"code": {code}, "state": {state}}
	client := &http.Client{Timeout: 3 * time.Second}
	assertLoginCallback(t, client, address.String()+"?"+query.Encode(), http.StatusOK)
	assertLoginCallback(t, client, address.String()+"?"+query.Encode(), http.StatusNotFound)
	prompt.release <- struct{}{}
	select {
	case result := <-done:
		if result.err != nil || result.code != code {
			t.Fatal("only the established callback should complete the login")
		}
	case <-ctx.Done():
		t.Fatal("valid callback did not complete login")
	}
}

type loginPromptBarrier struct {
	started chan struct{}
	release chan struct{}
}

func (p loginPromptBarrier) Write(raw []byte) (int, error) {
	close(p.started)
	<-p.release
	return len(raw), nil
}

func assertLoginCallback(t *testing.T, client *http.Client, target string, want int) {
	t.Helper()
	response, err := client.Get(target)
	if err != nil {
		t.Fatal("did not receive a loopback response")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != want {
		t.Fatalf("loopback status %d, want %d", response.StatusCode, want)
	}
}

func TestAuthLoginRejectsUntrustedPortalResponses(t *testing.T) {
	const marker = "secret-from-untrusted-response"
	attackerCalls := new(atomic.Int32)
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(redirectTarget.Close)
	directory := protectedFixtureDir(t)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(directory, "kaname.pem")
	writeFixture(t, key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	token := signedFixture(t, private)
	segments := strings.Split(token, ".")
	claims, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		t.Fatal(err)
	}
	_, unrelatedSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedInput := segments[0] + "." + segments[1]
	wrongSignatureToken := signedInput + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(unrelatedSigner, []byte(signedInput)))
	var signedClaims struct{ Exp int64 }
	if err := json.Unmarshal(claims, &signedClaims); err != nil {
		t.Fatal(err)
	}
	tokenExpiry := time.Unix(signedClaims.Exp, 0).UTC()
	sessionID := strings.Repeat("A", 43)
	bridgeCode := strings.Repeat("C", 42) + "A"
	for _, test := range []struct {
		name      string
		startMode string
		status    int
		redeem    func(http.ResponseWriter, *http.Request)
		acr       string
		want      error
		wantExit  int
	}{
		{name: "portal creation rate limit", status: http.StatusTooManyRequests, want: portalStatusError(http.StatusTooManyRequests), wantExit: 10},
		{name: "portal creation unavailable", status: http.StatusServiceUnavailable, want: portalStatusError(http.StatusServiceUnavailable), wantExit: 10},
		{name: "cross-origin verification URL", startMode: "cross-origin", want: errPortalResponse},
		{name: "duplicate response field", startMode: "duplicate", want: errPortalResponse},
		{name: "expired session", startMode: "expired", want: errPortalResponse},
		{name: "unbounded session expiry", startMode: "too-long", want: errPortalResponse},
		{name: "oversized response", startMode: "large", want: errPortalResponse},
		{name: "redirected redemption", want: errPortalRedeem, redeem: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", redirectTarget.URL+"/"+marker)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}},
		{name: "redemption rate limit", want: errPortalRedeem, wantExit: 10, redeem: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}},
		{name: "redemption unavailable", want: errPortalRedeem, wantExit: 10, redeem: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}},
		{name: "ambiguous redemption", want: errPortalRedeem, redeem: func(w http.ResponseWriter, r *http.Request) {
			connection, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = connection.Close()
			}
		}},
		{name: "wrong token expiry", want: errPortalIdentity, redeem: func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"accessToken":%q,"expiresAt":%q}`, token, tokenExpiry.Add(time.Second).Format(time.RFC3339))
		}},
		{name: "wrong signing key", want: errPortalIdentity, redeem: func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"accessToken":%q,"expiresAt":%q}`, wrongSignatureToken, tokenExpiry.Format(time.RFC3339))
		}},
		{name: "insufficient ACR", acr: "3", want: errPortalIdentity, redeem: func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"accessToken":%q,"expiresAt":%q}`, token, tokenExpiry.Format(time.RFC3339))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var redeemed atomic.Int32
			started := make(chan loginStart, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case portalSessions:
					if test.status != 0 {
						w.WriteHeader(test.status)
						return
					}
					var request loginStart
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Error("invalid initial login request")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					endpoint := "https://" + r.Host + portalSessions + "/" + sessionID
					expires := time.Now().UTC().Add(time.Minute)
					w.WriteHeader(http.StatusCreated)
					switch test.startMode {
					case "cross-origin":
						endpoint = redirectTarget.URL + portalSessions + "/" + sessionID
					case "expired":
						expires = expires.Add(-2 * time.Minute)
					case "too-long":
						expires = expires.Add(5 * time.Minute)
					case "duplicate":
						fmt.Fprintf(w, `{"sessionId":%q,"verificationUrl":%q,"userCode":"ABCD-2345","expiresAt":%q,"sessionId":%q}`,
							sessionID, endpoint, expires.Format(time.RFC3339), sessionID)
						return
					case "large":
						defer fmt.Fprint(w, strings.Repeat(" ", maxPortalJSON))
					}
					fmt.Fprintf(w, `{"sessionId":%q,"verificationUrl":%q,"userCode":"ABCD-2345","expiresAt":%q}`,
						sessionID, endpoint, expires.Format(time.RFC3339))
					if test.redeem != nil {
						started <- request
					}
				case portalSessions + "/" + sessionID + ":redeem":
					redeemed.Add(1)
					if test.redeem == nil {
						t.Error("invalid session was redeemed")
						w.WriteHeader(http.StatusNotFound)
						return
					}
					test.redeem(w, r)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			ca := filepath.Join(protectedFixtureDir(t), "ca.pem")
			writeFixture(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			configured := profile{
				APIURL: "https://iori.invalid", PortalURL: server.URL, CAFile: ca,
				Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
				Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: key}},
			}
			type result struct {
				credential storedCredential
				err        error
			}
			done := make(chan result, 1)
			var diagnostics bytes.Buffer
			go func() {
				credential, err := browserLogin(t.Context(), configured, loginOptions{acr: test.acr, noBrowser: true}, &diagnostics)
				done <- result{credential: credential, err: err}
			}()
			wantRedemptions := int32(0)
			if test.redeem != nil {
				wantRedemptions = 1
				select {
				case request := <-started:
					query := url.Values{"code": {bridgeCode}, "state": {request.State}}
					assertLoginCallback(t, &http.Client{Timeout: 3 * time.Second}, request.Callback+"?"+query.Encode(), http.StatusOK)
				case <-time.After(5 * time.Second):
					t.Fatal("the trusted portal did not start a session")
				}
			}
			select {
			case got := <-done:
				wantExit := test.wantExit
				if wantExit == 0 {
					wantExit = 1
				}
				if !errors.Is(got.err, test.want) || ioriclient.ExitCode(got.err) != wantExit || got.credential != (storedCredential{}) ||
					redeemed.Load() != wantRedemptions || attackerCalls.Load() != 0 {
					t.Fatalf("rejected flow returned wrong outcome, exit %d, redemption count %d, redirects %d", ioriclient.ExitCode(got.err), redeemed.Load(), attackerCalls.Load())
				}
				if visible := diagnostics.String() + got.err.Error(); strings.Contains(visible, token) || strings.Contains(visible, wrongSignatureToken) || strings.Contains(visible, marker) ||
					strings.Contains(visible, bridgeCode) || strings.Contains(visible, redirectTarget.URL) {
					t.Fatal("login printed untrusted response data or a credential")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("login failed to reject an invalid exchange promptly")
			}
		})
	}
}
