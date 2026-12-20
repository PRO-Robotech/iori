// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	vaultReadTestEnvironment = "ien-0123456789abcdefg"
	vaultReadTestSecret      = "ise-0123456789abcdefg"
	vaultReadTestConfig      = "icf-0123456789abcdefg"
	vaultReadTestValue       = "sensitive-fixture-value"
	vaultReadTestValues      = `{"empty":"","password":"` + vaultReadTestValue + `"}`
	vaultReadTestVersion     = "9223372036854775807"
)

func TestVaultReadCommands(t *testing.T) {
	secret := vaultReadFixtureMetadata("secret", vaultReadTestSecret, "registered")
	config := vaultReadFixtureMetadata("config", vaultReadTestConfig, "registered")
	const cursor = "v1.key.vault-fixture-cursor"
	for _, tt := range []struct {
		name, method, uri, request, response, projection string
		args                                             []string
		withValues                                       bool
	}{
		{"secret list", "GET", "/iori/v1/secrets?environmentId=" + vaultReadTestEnvironment + "&pageSize=1", "",
			`{"secrets":[],"nextPageToken":"` + cursor + `"}`, `"secrets":[]`,
			[]string{"secret", "list", "--env", "env/" + vaultReadTestEnvironment, "--page-size", "1"}, false},
		{"config list", "GET", "/iori/v1/configs?environmentId=" + vaultReadTestEnvironment, "",
			`{"configs":[` + config + `]}`, `"configs":[`,
			[]string{"config", "list", "--env", vaultReadTestEnvironment}, false},
		{"secret get", "GET", "/iori/v1/secrets/" + vaultReadTestSecret, "", secret, `"id":"` + vaultReadTestSecret + `"`,
			[]string{"secret", "get", "--secret", vaultReadTestSecret}, false},
		{"config get", "GET", "/iori/v1/configs/" + vaultReadTestConfig, "",
			`{"config":` + vaultReadFixtureMetadata("config", vaultReadTestConfig, "pending") + `}`, `"registration":"pending"`,
			[]string{"config", "get", "--config", vaultReadTestConfig}, false},
		{"config values", "GET", "/iori/v1/configs/" + vaultReadTestConfig + "?includeValues=true", "",
			`{"config":` + config + `,"values":` + vaultReadTestValues + `}`, `"config":{`,
			[]string{"config", "get", "--config", "config/" + vaultReadTestConfig, "--include-values"}, true},
		{"secret version", "POST", "/iori/v1/secrets/" + vaultReadTestSecret + ":readValue", `{"version":"` + vaultReadTestVersion + `"}`,
			`{"secret":` + secret + `,"values":` + vaultReadTestValues + `}`, `"secret":{`,
			[]string{"secret", "read", "--secret", "secret/" + vaultReadTestSecret, "--version", vaultReadTestVersion}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			directory := protectedFixtureDir(t)
			path := filepath.Join(directory, "values.json")
			args := tt.args
			if tt.withValues {
				args = append(args, "--out-file", path)
			}
			var calls atomic.Int32
			configureReadCommandFixture(t, directory, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != tt.method || r.URL.RequestURI() != tt.uri || string(body) != tt.request ||
					(tt.request != "" && r.Header.Get("Content-Type") != "application/json") {
					t.Errorf("unexpected read request %s %s", r.Method, r.URL.RequestURI())
				}
				if tt.withValues {
					info, err := os.Stat(path)
					if err != nil || info.Mode().Perm() != 0600 || info.Size() != 0 {
						t.Error("values file was not reserved privately before the disclosure request")
					}
				}
				fmt.Fprint(w, tt.response)
			}))
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), args, &stdout, &stderr)
			if code != 0 || calls.Load() != 1 || !json.Valid(stdout.Bytes()) || !strings.Contains(stdout.String(), tt.projection) || stderr.Len() != 0 {
				t.Fatalf("read exited %d after %d requests, stdout bytes %d, stderr bytes %d", code, calls.Load(), stdout.Len(), stderr.Len())
			}
			if strings.Contains(stdout.String(), `"values"`) || strings.Contains(stdout.String(), vaultReadTestValue) {
				t.Fatal("CLI wrote values to stdout")
			}
			if tt.name == "secret list" && !strings.Contains(stdout.String(), cursor) {
				t.Fatal("CLI dropped the next-page token from an empty page")
			}
			if tt.withValues {
				raw, err := os.ReadFile(path)
				info, statErr := os.Stat(path)
				if err != nil || statErr != nil || string(bytes.TrimSpace(raw)) != vaultReadTestValues || info.Mode().Perm() != 0600 {
					t.Fatal("protected values file did not contain the exact value map")
				}
			}
		})
	}
}

func TestVaultMetadataRetryRequiresExplicitAPIInstruction(t *testing.T) {
	const unavailable = `{"code":14,"message":"required dependency is unavailable","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"DEPENDENCY_UNAVAILABLE","metadata":{"retryable":"true","nextAction":"retry_same_request"}}]}`
	const quota = `{"code":8,"message":"request rate limit exceeded","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"RATE_LIMITED","metadata":{"retryable":"true","nextAction":"retry_same_request"}}]}`
	const list = "/iori/v1/configs?environmentId=" + vaultReadTestEnvironment + "&pageSize=1&pageToken=v1.key.catalog-cursor"
	const item = "/iori/v1/secrets/" + vaultReadTestSecret
	for _, tc := range []struct {
		name, response, after string
		status                int
		kind                  string
		requests              int32
		success               bool
	}{
		{"list after a confirmed outage", unavailable, "", 503, "list", 2, true},
		{"get after a confirmed outage", unavailable, "", 503, "get", 2, true},
		{"rate limit with server delay", quota, "1", 429, "list", 2, true},
		{"rate limit without delay", quota, "", 429, "list", 1, false},
		{"bounded exhaustion", unavailable, "", 503, "get", 3, false},
		{"unverified", "{}", "", 503, "list", 1, false},
		{"truncated", unavailable[:len(unavailable)-1], "", 503, "list", 1, false},
		{"forbidden", unavailable, "", 403, "get", 1, false},
		{"wrong next action", strings.Replace(unavailable, "retry_same_request", "contact_operator", 1), "", 503, "list", 1, false},
		{"not retryable", strings.Replace(unavailable, "true", "false", 1), "", 503, "get", 1, false},
		{"delay exceeds budget", unavailable, "300", 503, "list", 1, false},
		{"changed credential", unavailable, "", 503, "invalidate", 1, false},
		{"config values", unavailable, "", 503, "values", 1, false},
		{"secret value", unavailable, "", 503, "read", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			output := filepath.Join(dir, "output")
			method, uri, success := "GET", list, `{"configs":[]}`
			args := []string{"config", "list", "--env", vaultReadTestEnvironment, "--page-size", "1", "--page-token", "v1.key.catalog-cursor"}
			switch tc.kind {
			case "get":
				uri, success = item, vaultReadFixtureMetadata("secret", vaultReadTestSecret, "registered")
				args = []string{"secret", "get", "--secret", vaultReadTestSecret}
			case "values":
				uri = "/iori/v1/configs/" + vaultReadTestConfig + "?includeValues=true"
				args = []string{"config", "get", "--config", vaultReadTestConfig, "--include-values", "--out-file", output}
			case "read":
				method, uri = "POST", item+":readValue"
				args = []string{"secret", "read", "--secret", vaultReadTestSecret, "--version", "1", "--out-file", output}
			}
			var count atomic.Int32
			configureReadCommandFixture(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != method || r.URL.RequestURI() != uri {
					t.Error("request scope changed")
				}
				n := count.Add(1)
				if tc.success && n == tc.requests {
					fmt.Fprint(w, success)
					return
				}
				if tc.kind == "invalidate" {
					if err := os.Remove(filepath.Join(dir, "token")); err != nil {
						t.Error(err)
					}
				}
				if tc.after != "" {
					w.Header().Set("Retry-After", tc.after)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.response)
			}))
			var out, stderr bytes.Buffer
			rc := run(t.Context(), args, &out, &stderr)
			if count.Load() != tc.requests || (rc == 0) != tc.success {
				t.Fatalf("expected %d requests, got %d with exit %d, diagnostic %q", tc.requests, count.Load(), rc, stderr.String())
			}
			if tc.success && (!json.Valid(out.Bytes()) || stderr.Len() != 0) || !tc.success && (out.Len() != 0 || stderr.Len() == 0) {
				t.Fatal("expected a single final response")
			}
			if tc.requests == 3 && strings.Count(stderr.String(), "HTTP 503") != 1 {
				t.Fatal("intermediate error leaked")
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("unexpected value output retained")
			}
		})
	}
}

func TestVaultReadRefusesExistingOutputsBeforeRequest(t *testing.T) {
	directory := protectedFixtureDir(t)
	var calls atomic.Int32
	configureReadCommandFixture(t, directory, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	existing := filepath.Join(directory, "existing")
	writeFixture(t, existing, []byte("preserve original"))
	symlink := filepath.Join(directory, "dangling")
	missing := filepath.Join(directory, "absent")
	if err := os.Symlink(missing, symlink); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(directory, "parent-link")
	if err := os.Symlink(directory, parentLink); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{existing, symlink, directory, filepath.Join(parentLink, "new")} {
		var stdout, stderr bytes.Buffer
		args := []string{"secret", "read", "--secret", "secret/" + vaultReadTestSecret, "--version", "1", "--out-file", target}
		if code := run(t.Context(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || calls.Load() != 0 {
			t.Fatalf("unsafe destination exited %d after %d requests", code, calls.Load())
		}
	}
	if raw, err := os.ReadFile(existing); err != nil || string(raw) != "preserve original" {
		t.Fatal("CLI changed a pre-existing output")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("CLI followed a dangling link")
	}
}

func TestVaultReadRejectsUnexpectedValuesWithoutDisclosure(t *testing.T) {
	secret := vaultReadFixtureMetadata("secret", vaultReadTestSecret, "registered")
	config := vaultReadFixtureMetadata("config", vaultReadTestConfig, "registered")
	for _, tt := range []struct {
		name, response string
		secretRead     bool
	}{
		{"unrequested config values", `{"config":` + config + `,"values":` + vaultReadTestValues + `}`, false},
		{"version mismatch", `{"secret":` + strings.Replace(secret, `"version":"`+vaultReadTestVersion+`"`, `"version":"1"`, 1) + `,"values":` + vaultReadTestValues + `}`, true},
		{"noncanonical version", `{"secret":` + strings.Replace(secret, `"version":"`+vaultReadTestVersion+`"`, `"version":`+vaultReadTestVersion, 1) + `,"values":` + vaultReadTestValues + `}`, true},
		{"nested unexpected field", `{"secret":` + strings.TrimSuffix(secret, `}`) + `,"value":"` + vaultReadTestValue + `"},"values":` + vaultReadTestValues + `}`, true},
		{"unmatched keys", `{"secret":` + secret + `,"values":{"extra":"` + vaultReadTestValue + `"}}`, true},
		{"duplicate key", `{"secret":` + secret + `,"values":{"empty":"","password":"` + vaultReadTestValue + `","password":"another"}}`, true},
		{"invalid Unicode", `{"secret":` + secret + `,"values":{"empty":"","password":"` + vaultReadTestValue + `\ud800"}}`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			directory := protectedFixtureDir(t)
			path := filepath.Join(directory, "values.json")
			args := []string{"config", "get", "--config", vaultReadTestConfig}
			if tt.secretRead {
				args = []string{"secret", "read", "--secret", vaultReadTestSecret, "--version", vaultReadTestVersion, "--out-file", path}
			}
			configureReadCommandFixture(t, directory, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, tt.response)
			}))
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), args, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
				strings.Contains(stderr.String(), vaultReadTestValue) {
				t.Fatalf("malformed response exited %d, stdout bytes %d, stderr bytes %d", code, stdout.Len(), stderr.Len())
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("CLI left an output file for an invalid response")
			}
		})
	}
}

func vaultReadFixtureMetadata(kind, id, registration string) string {
	return fmt.Sprintf(`{"id":%q,"kind":%q,"address":{"accountId":"account","projectId":"project",`+
		`"applicationId":"iap-0123456789abcdefg","environmentId":%q},"name":"example","version":%q,"registration":%q,`+
		`"createdAt":"2026-11-28T00:00:00Z","updatedAt":"2026-11-28T00:00:01Z","keys":["empty","password"]}`,
		id, kind, vaultReadTestEnvironment, vaultReadTestVersion, registration)
}

func configureReadCommandFixture(t *testing.T, directory string, handler http.Handler) ed25519.PrivateKey {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", directory)
	t.Setenv("IORI_PROFILE", "fixture")
	profileDir := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profileDir, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	token := signedFixture(t, private)
	tokenPath := filepath.Join(directory, "token")
	writeFixture(t, tokenPath, []byte(token))
	t.Setenv("IORI_TOKEN_FILE", tokenPath)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Idempotency-Key") != "" {
			t.Error("read used incorrect authorization or sent an idempotency key")
		}
		w.Header().Set("Content-Type", "application/json")
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	writeFixture(t, filepath.Join(profileDir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	profileJSON, err := json.Marshal(profile{
		APIURL: server.URL, CAFile: "ca.pem", Issuer: "https://kaname.invalid", Audience: "iori-fixture", PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(profileDir, "fixture.json"), profileJSON)
	return private
}

func TestGetCatalogVaultMetadataOnly(t *testing.T) {
	secret := vaultReadFixtureMetadata("secret", vaultReadTestSecret, "registered")
	config := vaultReadFixtureMetadata("config", vaultReadTestConfig, "pending")
	for _, tc := range []struct {
		args, uri, response, want string
		code                      int
	}{
		{"get secrets --env " + vaultReadTestEnvironment + " --page-size 1", "secrets?environmentId=" + vaultReadTestEnvironment + "&pageSize=1", `{"secrets":[` + secret + `]}`, "registered", 0},
		{"get configs --env " + vaultReadTestEnvironment + " -o wide", "configs?environmentId=" + vaultReadTestEnvironment, `{"configs":[` + config + `]}`, vaultReadTestEnvironment, 0},
		{"get config " + vaultReadTestConfig + " -o name", "configs/" + vaultReadTestConfig, `{"config":` + config + `}`, "config/" + vaultReadTestConfig, 0},
		{"get secret/" + vaultReadTestSecret, "secrets/" + vaultReadTestSecret, secret, vaultReadTestVersion, 0},
		{"get secret " + vaultReadTestSecret + " -o json", "secrets/" + vaultReadTestSecret, secret, `"kind":"secret"`, 0},
		{"get config/" + vaultReadTestConfig + " -o json", "configs/" + vaultReadTestConfig, `{"config":` + config + `,"values":` + vaultReadTestValues + `}`, "", 1},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var calls atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.RequestURI() != "/iori/v1/"+tc.uri {
					t.Error("unexpected metadata request")
				}
				fmt.Fprint(w, tc.response)
			}))
			var out, diag bytes.Buffer
			code := run(t.Context(), strings.Fields(tc.args), &out, &diag)
			if calls.Load() != 1 || code != tc.code || !strings.Contains(out.String(), tc.want) ||
				(code == 0 && diag.Len() != 0) || (code != 0 && out.Len() != 0) || strings.Contains(out.String()+diag.String(), vaultReadTestValue) ||
				(!strings.HasSuffix(tc.args, "-o json") && strings.Contains(out.String(), "password")) {
				t.Fatalf("metadata read returned code %d after %d calls with %d+%d bytes", code, calls.Load(), out.Len(), diag.Len())
			}
		})
	}
}
