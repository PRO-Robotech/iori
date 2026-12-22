//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSelfServiceKanameFormsAndRetryPaths(t *testing.T) {
	type form struct {
		kind, route, reply   string
		session, nextSession string
		fields               map[string]string
		status               int
	}
	const unverified = `{"session":{"emailVerified":false}}`
	const verified = `{"session":{"emailVerified":true}}`
	register := form{kind: "register", route: "register", reply: unverified, nextSession: registerTestSession,
		fields: map[string]string{"email": registerTestEmail, "password": registerTestPassword}}
	login := register
	login.kind, login.route = "login", "login"
	alreadyVerified := login
	alreadyVerified.reply = verified
	confirm := form{kind: "verify-email-confirm", route: "verify-email/confirm", reply: verified,
		session: registerTestSession, fields: map[string]string{"code": registerTestCode}}
	resend := form{kind: "verify-email", route: "verify-email", reply: "{}", session: registerTestSession}
	throttled := resend
	throttled.status, throttled.reply = http.StatusTooManyRequests, registerTestLeak
	recover := form{kind: "recovery", route: "recovery", reply: `{"nextStep":"` + registerTestLeak + `"}`,
		fields: map[string]string{"email": registerTestEmail}}
	complete := form{kind: "recovery-complete", route: "recovery/complete", reply: verified,
		fields: map[string]string{"email": registerTestEmail, "code": registerTestCode, "newPassword": registerTestPassword}}
	consumed := complete
	consumed.status, consumed.reply = http.StatusBadRequest, registerTestLeak
	needsVerification := complete
	needsVerification.reply = unverified
	onePassword := registerTestPassword + "\n"
	twoPasswords := onePassword + onePassword
	for _, tc := range []struct {
		command, input, output, diagnostic string
		exit                               int
		forms                              []form
	}{
		{"register", twoPasswords + registerTestCode, "Email verified.", "Code from the Kaname confirmation email", 0, []form{register, confirm}},
		{"register", twoPasswords, "", "auth verify-email --profile " + authStatusFixtureProfile, 3, []form{register}},
		{"register", onePassword + "mismatched", "", "the two password entries must match", 3, nil},
		{"verify-email", onePassword + registerTestCode, "Email verified.", "", 0, []form{login, confirm}},
		{"verify-email --resend", registerTestPassword, "Email verified.", "", 0, []form{alreadyVerified}},
		{"verify-email --resend", onePassword + registerTestCode, "Email verified.", "", 0, []form{login, resend, confirm}},
		{"verify-email --resend", onePassword, "", "Retry after 30 seconds", 10, []form{login, throttled}},
		{"recover", "", "If recovery is available for this address", "", 0, []form{recover}},
		{"recover --complete", registerTestCode + "\n" + twoPasswords, "Password reset.", "", 0, []form{complete}},
		{"recover --complete", registerTestCode + "\n" + twoPasswords, "Confirm the address with iori auth verify-email", "", 0, []form{needsVerification}},
		{"recover --complete", registerTestCode + "\n" + twoPasswords, "", "For an expired code", 10, []form{consumed}},
	} {
		t.Run(tc.command+"/"+tc.output+tc.diagnostic, func(t *testing.T) {
			var calls atomic.Int32
			server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				index := int(calls.Add(1) - 1)
				if index/2 >= len(tc.forms) {
					t.Error("unexpected extra Kaname request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				step := tc.forms[index/2]
				if r.TLS == nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cache-Control") != "no-store" ||
					adminRegistrationTestCookie(r, "kaname_session") != step.session {
					t.Error("Kaname requests must only carry the expected in-memory session over HTTPS")
				}
				w.Header().Set("Content-Type", "application/json")
				token := fmt.Sprintf("%s%d", registerTestCSRF, index/2)
				if index%2 == 0 {
					if r.Method != http.MethodGet || r.URL.String() != "/iam/v1/auth/csrf?form="+step.kind {
						t.Error("expected the exact Kaname CSRF form")
					}
					setAdminRegistrationTestCookie(w, "kaname_form", token)
					_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": token})
					return
				}
				if r.Method != http.MethodPost || r.URL.String() != "/iam/v1/auth/"+step.route ||
					r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" ||
					adminRegistrationTestCookie(r, "kaname_form") != token {
					t.Error("submitted form did not match the vetted HTTPS endpoint and cookie")
				}
				var actual map[string]string
				expected := map[string]string{"csrfToken": token}
				maps.Copy(expected, step.fields)
				if err := json.NewDecoder(r.Body).Decode(&actual); err != nil || !maps.Equal(actual, expected) {
					t.Error("Kaname received unexpected form fields")
				}
				if step.nextSession != "" {
					setAdminRegistrationTestCookie(w, "kaname_session", step.nextSession)
				}
				if step.status != 0 {
					w.Header().Set("Retry-After", "30")
					w.WriteHeader(step.status)
				}
				_, _ = io.WriteString(w, step.reply)
			})
			configureDirectKanameProfile(t, server)
			args := append([]string{"auth"}, strings.Fields(tc.command)...)
			args = append(args, "--profile", authStatusFixtureProfile)
			cmd, err := parseCommand(args)
			if err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			input := strings.NewReader(registerTestEmail + "\n" + tc.input)
			if exit := runLocalSelfService(t.Context(), cmd, input, &out, &diag); exit != tc.exit ||
				!strings.Contains(out.String(), tc.output) || !strings.Contains(diag.String(), tc.diagnostic) ||
				(tc.exit != 0 && out.Len() != 0) || int(calls.Load()) != len(tc.forms)*2 {
				t.Fatalf("unexpected response or requests for self-service command, exit=%d, requests=%d", exit, calls.Load())
			}
			assertAdminRegistrationSecretsRedacted(t, &out, &diag)
			if tc.output == "Email verified." || tc.output == "Password reset." {
				suffix := " --profile " + authStatusFixtureProfile
				if !strings.HasSuffix(out.String(), "\n  iori auth login --acr 2"+suffix+
					"\n  iori auth login --registration --acr 2"+suffix+"\n  iori get accounts"+suffix+"\n") {
					t.Error("account discovery did not preserve the active profile and both sign-ins")
				}
			} else if strings.Contains(out.String(), "auth login") || strings.Contains(out.String(), "get accounts") {
				t.Error("suggested opening the catalog before verification")
			}
			if strings.Contains(out.String()+diag.String(), registerTestEmail) {
				t.Fatal("self-service result printed the email")
			}
			path, err := credentialPath(authStatusFixtureProfile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("self-service wrote a persistent login credential")
			}
		})
	}
}

func TestSelfServiceNextCommandsMatchCurrentInterface(t *testing.T) {
	const signIn = "auth login --acr 2"
	const verify = "Email verified."
	installed, ok := parseAdminTunnelAuth([]string{"verify-email"})
	if !ok {
		t.Fatal("cannot parse installed verification")
	}
	result := selfServiceSignIn(installed.auth, "verified", verify)
	if !strings.HasSuffix(result.Next, "\n  "+signIn+"\n  auth login --registration --acr 2\n  get accounts") {
		t.Fatalf("installed verification instructions %q", result.Next)
	}
	installed.auth.output = "json"
	if got := selfServiceSignIn(installed.auth, "verified", verify); got != (selfServiceResult{
		"verified", "Email verified. Sign in with auth login --acr 2 inside iori admin attach --port PORT console.",
	}) {
		t.Fatalf("installed verification result %+v", got)
	}
	for _, profile := range []string{"default", "other"} {
		cmd := command{profile: profile, output: "table"}
		result := selfServiceSignIn(cmd, "verified", verify)
		lines := strings.Split(result.Next, "\n")
		if len(lines) != 5 {
			t.Fatalf("expected three next commands, got %q", result.Next)
		}
		for _, line := range lines[2:] {
			args := strings.Fields(line)
			if len(args) < 2 || args[0] != "iori" {
				t.Fatalf("expected local command %q", line)
			}
			next, err := parseCommand(args[1:])
			if err != nil || next.profile != profile {
				t.Fatalf("invalid next command %q for %s: %v", line, profile, err)
			}
		}
		cmd.output = "json"
		if got := selfServiceSignIn(cmd, "verified", verify).Next; got != verify+" Sign in with "+strings.TrimSpace(lines[2])+"." {
			t.Fatalf("unexpected JSON next step for %s: %q", profile, got)
		}
	}
}

func TestSelfServiceRejectsSecretsInCommandArguments(t *testing.T) {
	for _, args := range [][]string{
		{"auth", "register", "--password", registerTestPassword},
		{"auth", "verify-email", "--code=" + registerTestCode},
		{"auth", "recover", "--email="},
		{"auth", "register", "--email", "private-address"},
		{"auth", "register", "--resend"},
		{"auth", "verify-email", "--complete"},
	} {
		var out, diag bytes.Buffer
		exit := run(t.Context(), args, &out, &diag)
		if exit != 2 || out.Len() != 0 || strings.Contains(diag.String(), "private-address") {
			t.Fatal("accepted or exposed an invalid self-service argument")
		}
		assertAdminRegistrationSecretsRedacted(t, &out, &diag)
	}
}

func configureDirectKanameProfile(t *testing.T, kaname *httptest.Server) authStatusFixture {
	t.Helper()
	fixture := configureAuthStatus(t)
	fixture.profile.Issuer = kaname.URL
	fixture.profile.CAFile = filepath.Join(fixture.dir, "test-ca.pem")
	writeFixture(t, fixture.profile.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kaname.Certificate().Raw}))
	writeDirectKanameProfile(t, fixture.profile, authStatusFixtureProfile)
	t.Setenv("IORI_PROFILE", authStatusFixtureProfile)
	return fixture
}

func writeDirectKanameProfile(t *testing.T, configured profile, name string) {
	t.Helper()
	path, err := profilePath(name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
}
