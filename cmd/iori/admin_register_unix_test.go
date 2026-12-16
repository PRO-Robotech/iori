//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	registerTestEmail    = "me@example.test"
	registerTestPassword = "  synthetic-rabbit-salsa-43λ  "
	registerTestCode     = "67TX1-3H2JM"
	registerTestCSRF     = "registration-csrf-fixture"
	confirmTestCSRF      = "verification-csrf-fixture"
	registerTestSession  = "unverified-session-fixture"
	registerTestLeak     = "untrusted-body-or-location-fixture"
)

func TestAdminRegisterFollowsKanameFormWithRotatedCookies(t *testing.T) {
	var calls atomic.Int32
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cache-Control") != "no-store" {
			t.Error("expected the Kaname HTTPS auth edge's session-only request")
		}
		if r.Method == http.MethodPost && (r.Header.Get("Origin") != "https://"+r.Host ||
			r.Header.Get("Content-Type") != "application/json") {
			t.Error("POST did not use the exact HTTPS origin and form content type")
		}
		w.Header().Set("Content-Type", "application/json")
		switch step := calls.Add(1); step {
		case 1:
			if r.Method != http.MethodGet || r.URL.String() != "/iam/v1/auth/csrf?form=register" || len(r.Cookies()) != 0 {
				t.Error("expected a fresh registration CSRF request")
			}
			setAdminRegistrationTestCookie(w, "kaname_form", "first-form-context")
			_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": registerTestCSRF})
		case 2:
			if r.Method != http.MethodPost || r.URL.String() != "/iam/v1/auth/register" ||
				adminRegistrationTestCookie(r, "kaname_form") != "first-form-context" || len(r.Cookies()) != 1 {
				t.Error("the registration did not preserve the fresh form context")
			}
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 3 ||
				body["email"] != registerTestEmail || body["password"] != registerTestPassword || body["csrfToken"] != registerTestCSRF {
				t.Error("registration did not send the exact three Kaname form fields")
			}
			setAdminRegistrationTestCookie(w, "kaname_form", "rotated-form-context")
			setAdminRegistrationTestCookie(w, "kaname_session", registerTestSession)
			_, _ = io.WriteString(w, `{"user":{"id":"usr-test"},"session":{"emailVerified":false}}`)
		case 3, 4:
			if adminRegistrationTestCookie(r, "kaname_form") != "rotated-form-context" ||
				adminRegistrationTestCookie(r, "kaname_session") != registerTestSession || len(r.Cookies()) != 2 {
				t.Error("verification did not reuse the new Kaname cookies")
			}
			if step == 3 {
				if r.Method != http.MethodGet || r.URL.String() != "/iam/v1/auth/csrf?form=verify-email-confirm" {
					t.Error("expected a CSRF token scoped to email confirmation")
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": confirmTestCSRF})
				return
			}
			if r.Method != http.MethodPost || r.URL.String() != "/iam/v1/auth/verify-email/confirm" {
				t.Error("expected the email confirmation form")
			}
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 2 ||
				body["code"] != registerTestCode || body["csrfToken"] != confirmTestCSRF {
				t.Error("confirmation did not send the exact two Kaname form fields")
			}
			setAdminRegistrationTestCookie(w, "kaname_session", "verified-session-fixture")
			_, _ = io.WriteString(w, `{"session":{"emailVerified":true}}`)
		default:
			t.Error("the client submitted an extra request")
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	})
	setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)

	var stdout, stderr bytes.Buffer
	input := io.MultiReader(strings.NewReader(registerTestPassword+"\r\n"), checkingAdminRegistrationInput{
		reader: strings.NewReader(registerTestCode),
		check: func() {
			if calls.Load() < 2 || !strings.Contains(stderr.String(), "code from the Kaname email") {
				t.Error("the client requested the email code before registration and its prompt")
			}
		},
	})
	if exit := runAdminRegister(t.Context(), []string{"--email", registerTestEmail}, input, &stdout, &stderr); exit != 0 || calls.Load() != 4 ||
		!strings.Contains(stdout.String(), "Email verified") || !strings.Contains(stderr.String(), "password required") {
		t.Fatalf("incomplete registration, exit %d, HTTPS requests %d", exit, calls.Load())
	}
	assertAdminRegistrationSecretsRedacted(t, &stdout, &stderr)
}

func TestAdminRegisterRejectsInvalidArgumentsAndInput(t *testing.T) {
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("invalid input reached Kaname")
		w.WriteHeader(http.StatusBadRequest)
	})
	setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)
	validArguments := []string{"--email", registerTestEmail}
	for _, test := range []struct {
		name  string
		args  []string
		input string
		want  int
	}{
		{"missing email", nil, "", 2},
		{"invalid email", []string{"--email", "me@example"}, "", 2},
		{"unsupported password flag", []string{"--email", registerTestEmail, "--password", registerTestPassword}, "", 2},
		{"empty password", validArguments, "\n", 3},
		{"truncated password line", validArguments, registerTestPassword, 3},
		{"invalid UTF-8", validArguments, "\xff\n", 3},
		{"embedded NUL", validArguments, "value\x00\n", 3},
		{"unbounded password", validArguments, strings.Repeat("x", adminRegistrationFormLimit+3) + "\n", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := runAdminRegister(t.Context(), test.args, strings.NewReader(test.input), &stdout, &stderr); got != test.want || stdout.Len() != 0 {
				t.Fatalf("exit %d, want %d and no success output", got, test.want)
			}
			assertAdminRegistrationSecretsRedacted(t, &stdout, &stderr)
		})
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	var stderr bytes.Buffer
	if got := runAdminRegister(t.Context(), validArguments, devNull, io.Discard, &stderr); got != 3 ||
		!strings.Contains(stderr.String(), "Cannot protect terminal echo") {
		t.Fatal("character device did not receive the protected input instructions")
	}
}

func TestAdminRegisterRejectsUnexpectedHTTPSResponses(t *testing.T) {
	var redirected atomic.Int32
	sink := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	for _, test := range []struct {
		name, body, location, contentType, diagnostic string
		stage                                         int32
		status, want                                  int
		input                                         string
	}{
		{name: "same origin redirect", stage: 1, status: 302, location: "/" + registerTestLeak, diagnostic: "unexpected redirect", want: 10},
		{name: "cross origin POST redirect", stage: 2, status: 307, location: sink.URL + "/" + registerTestLeak, diagnostic: "unexpected redirect", want: 10},
		{name: "rate limited", stage: 2, status: 429, body: registerTestLeak, diagnostic: "rate limited", want: 10},
		{name: "server unavailable", stage: 2, status: 503, body: registerTestLeak, diagnostic: "temporarily unavailable", want: 10},
		{name: "malformed response", stage: 1, status: 200, body: registerTestLeak, diagnostic: "invalid response", want: 10},
		{name: "non-json response", stage: 1, status: 200, body: `{"csrfToken":"valid-looking"}`, contentType: "text/html", diagnostic: "invalid response", want: 10},
		{name: "large response", stage: 1, status: 200, body: strings.Repeat(" ", adminRegistrationReplyLimit+1), diagnostic: "invalid response", want: 10},
		{name: "missing CSRF token", stage: 1, status: 200, body: `{}`, diagnostic: "invalid response", want: 10},
		{name: "unexpected initial state", stage: 2, status: 200, body: `{"session":{"emailVerified":true}}`, diagnostic: "unexpected email verification state", want: 10},
		{name: "missing initial state", stage: 2, status: 200, body: `{"session":{}}`, diagnostic: "unexpected email verification state", want: 10},
		{name: "missing code after registration", stage: 2, status: 200, body: `{"session":{"emailVerified":false}}`, input: registerTestPassword + "\n", diagnostic: "Cannot read the email verification code", want: 3},
		{name: "rejected code", stage: 4, status: 401, body: registerTestLeak, diagnostic: "check the supplied values", want: 10},
		{name: "still unverified", stage: 4, status: 200, body: `{"session":{"emailVerified":false}}`, diagnostic: "unexpected email verification state", want: 10},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				step := calls.Add(1)
				if step > test.stage || r.URL.Path == "/"+registerTestLeak {
					t.Error("registration proceeded after a terminal result")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if step == test.stage {
					if test.contentType != "" {
						w.Header().Set("Content-Type", test.contentType)
					}
					if test.location != "" {
						w.Header().Set("Location", test.location)
					}
					w.WriteHeader(test.status)
					_, _ = io.WriteString(w, test.body)
					return
				}
				if step == 2 {
					_, _ = io.WriteString(w, `{"session":{"emailVerified":false}}`)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": registerTestCSRF})
			})
			setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)
			input := test.input
			if input == "" {
				input = registerTestPassword + "\n" + registerTestCode + "\n"
			}
			var stdout, stderr bytes.Buffer
			if got := runAdminRegister(t.Context(), []string{"--email", registerTestEmail}, strings.NewReader(input), &stdout, &stderr); got != test.want ||
				stdout.Len() != 0 || calls.Load() != test.stage || !strings.Contains(stderr.String(), test.diagnostic) {
				t.Fatalf("exit %d, want %d, calls %d, want %d, expected safe diagnostic %q", got, test.want, calls.Load(), test.stage, test.diagnostic)
			}
			assertAdminRegistrationSecretsRedacted(t, &stdout, &stderr)
		})
	}
	if redirected.Load() != 0 {
		t.Fatal("the client followed a redirect to a different HTTPS origin")
	}
}

func TestAdminRegisterRequiresConfiguredHTTPSAndCA(t *testing.T) {
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("invalid trust configuration reached the Kaname endpoint")
		w.WriteHeader(http.StatusBadRequest)
	})
	setAdminRegistrationTestConfig(t, server.URL, server.Certificate().Raw)
	for _, origin := range []string{"", "http" + strings.TrimPrefix(server.URL, "https"), server.URL + "/private", server.URL + "#fragment", "https://user:pass@127.0.0.1"} {
		t.Setenv("IORI_ADMIN_KANAME_ORIGIN", origin)
		if got := runAdminRegister(t.Context(), []string{"--email", registerTestEmail}, strings.NewReader("unused\n"), io.Discard, io.Discard); got != 2 {
			t.Fatal("an origin without the exact HTTPS origin format was accepted")
		}
	}
	t.Setenv("IORI_ADMIN_KANAME_ORIGIN", server.URL)
	t.Setenv("IORI_ADMIN_CA_FILE", "")
	if got := runAdminRegister(t.Context(), []string{"--email", registerTestEmail}, strings.NewReader("unused\n"), io.Discard, io.Discard); got != 2 {
		t.Fatal("an explicit trust source was not required")
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	setAdminRegistrationTestConfig(t, server.URL, closeCertificate(t, root, root, nil).Certificate[0])
	var stderr bytes.Buffer
	if got := runAdminRegister(t.Context(), []string{"--email", registerTestEmail}, strings.NewReader(registerTestPassword+"\n"), io.Discard, &stderr); got != 10 ||
		!strings.Contains(stderr.String(), "configured Kaname HTTPS origin") {
		t.Fatalf("untrusted TLS certificate returned exit %d", got)
	}
	assertAdminRegistrationSecretsRedacted(t, &bytes.Buffer{}, &stderr)
}

type checkingAdminRegistrationInput struct {
	reader io.Reader
	check  func()
}

func (r checkingAdminRegistrationInput) Read(data []byte) (int, error) {
	r.check()
	return r.reader.Read(data)
}

func newAdminRegistrationTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func setAdminRegistrationTestConfig(t *testing.T, origin string, cert []byte) {
	t.Helper()
	path := filepath.Join(protectedTestDirectory(t), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IORI_ADMIN_KANAME_ORIGIN", origin)
	t.Setenv("IORI_ADMIN_CA_FILE", path)
}

func setAdminRegistrationTestCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func adminRegistrationTestCookie(r *http.Request, name string) string {
	cookie, _ := r.Cookie(name)
	if cookie == nil {
		return ""
	}
	return cookie.Value
}

func assertAdminRegistrationSecretsRedacted(t *testing.T, stdout, stderr *bytes.Buffer) {
	t.Helper()
	for _, secret := range []string{strings.TrimSpace(registerTestPassword), registerTestCode, registerTestSession,
		registerTestCSRF, confirmTestCSRF, registerTestLeak} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Fatal("registration printed a credential or untrusted response data")
		}
	}
}
