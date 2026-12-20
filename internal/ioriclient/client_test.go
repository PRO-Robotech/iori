// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testEnv       = "ien-0123456789abcdefg"
	testApp       = "iap-0123456789abcdefg"
	testOperation = "ior0123456789abcdefg"
	testRequest   = "40a03bdc-b55f-4944-97dd-dc8a43aecae8"
	testBearer    = "bearer-private-value"
	testKey       = "original-mutation-key"
	testBase      = "opaque-write-precondition"
	testAddress   = `{"accountId":"acc-test","projectId":"prj-test","applicationId":"` + testApp + `","environmentId":"` + testEnv + `"}`
	testSpec      = `{"schemaVersion":"1","components":[{"componentId":"web","kind":"web","args":{"values":[]}}]}`
	testSnapshot  = `{"revision":"1","createdAt":"2026-11-28T00:00:00Z","specDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","normalizationVersion":"1","spec":` + testSpec + `,"componentFingerprints":[]}`
	envPath       = "/iori/v1/environments/" + testEnv
)

func testCredential(context.Context) (Credential, error) {
	return Credential{Bearer: testBearer, SubjectID: "user:usr-test", ClientID: "cli-test"}, nil
}

func testConfig(t *testing.T, server *httptest.Server) Config {
	t.Helper()
	caFile := filepath.Join(protectedFixtureDir(t), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, cert, 0600); err != nil {
		t.Fatal(err)
	}
	return Config{Origin: server.URL, CAFile: caFile, Credentials: testCredential}
}

func newTestClient(t *testing.T, serve http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTLSServer(serve)
	t.Cleanup(server.Close)
	c, err := New(testConfig(t, server))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func envelope(response string) string {
	return `{"id":"` + testOperation + `","createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z","done":true,"response":` + response + `}`
}

func testReceipt(address string) string {
	return `{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","address":` + address +
		`,"committedAt":"2026-11-28T00:00:00Z","revision":"11","result":"saved"}`
}

func replaceInput() *ioriv1.ReplaceSpecInput {
	return &ioriv1.ReplaceSpecInput{
		WritePrecondition: testBase,
		Spec: &ioriv1.ApplicationSpec{
			SchemaVersion: "1",
			Components: []*ioriv1.ComponentSpec{{
				ComponentId: "web", Kind: "web", Args: &ioriv1.StringValues{},
			}},
		},
	}
}

func TestBearerIsConfinedAcrossRedirects(t *testing.T) {
	var redirected atomic.Int32
	sink := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same-origin" {
			redirected.Add(1)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testBearer {
			t.Error("destination did not receive the verified credential")
		}
		location := sink.URL + "/cross-origin"
		wantVault := "Bearer " + testVaultJWT
		if r.Method == http.MethodGet {
			location = "/same-origin"
			wantVault = ""
		}
		if r.Header.Get(vaultAuthorizationHeader) != wantVault {
			t.Error("redirecting Iori endpoint received the wrong Vault credential")
		}
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	client.vaultCredentials = func(context.Context) (Credential, error) {
		return Credential{Bearer: testVaultJWT, SubjectID: "user:usr-test", ClientID: "vault-client"}, nil
	}
	_, _, getErr := client.GetEnvironment(t.Context(), testEnv)
	_, _, postErr := client.ReplaceSpec(t.Context(), &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, replaceInput(), testKey)
	if ExitCode(getErr) != 1 || ExitCode(postErr) != 10 || !errors.Is(postErr, ErrAmbiguous) || redirected.Load() != 0 {
		t.Fatalf("GET error %v, POST error %v, redirected %d", getErr, postErr, redirected.Load())
	}
}

func TestCredentialTransportUsesHTTP1WithHTTP2Available(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.ProtoMajor != 1 || req.Header.Get("Authorization") != "Bearer "+testBearer {
			t.Error("expected verified credential on HTTP/1")
		}
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := New(testConfig(t, server))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.GetEnvironment(t.Context(), testEnv); ExitCode(err) != 1 {
		t.Fatalf("unexpected read result: %v", err)
	}
}

func TestStrictOrigin(t *testing.T) {
	for _, origin := range []string{
		"", "http://iori.example.org", "https:iori.example.org", "https://",
		" https://iori.example.org", "https://iori.example.org/a", "https://iori.example.org/%2F",
		"https://iori.example.org//", "https://user:secret@iori.example.org",
		"https://iori.example.org?", "https://iori.example.org#", "https://iori.example.org#secret",
		"https://iori.example.org:0", "https://iori.example.org:65536", "https://iori.example.org:",
		"https://::1", "https://[fe80::1%25eth0]", "https://iori.example.org\\evil",
		"https://[iori.example.org]", "https://iori..example.org",
		"https://-iori.example.org", "https://iori-.example.org", "https://io_ri.example.org",
		"https://ióri.example.org", "https://" + strings.Repeat("a", 64) + ".example.org",
	} {
		if _, err := NormalizeOrigin(origin); ExitCode(err) != 2 {
			t.Errorf("accepted invalid origin %q", origin)
		}
	}
	for raw, want := range map[string]string{
		"https://Iori.Example.org:443/":               "https://iori.example.org",
		"https://127.0.0.1:8443":                      "https://127.0.0.1:8443",
		"https://[2001:0DB8::1]:8443":                 "https://[2001:db8::1]:8443",
		"https://" + strings.Repeat("A", 63) + ".org": "https://" + strings.Repeat("a", 63) + ".org",
	} {
		if got, err := NormalizeOrigin(raw); err != nil || got != want {
			t.Errorf("origin %q = %q, %v", raw, got, err)
		}
	}
}

func TestCatalogAndReservationNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"7", true},
		{"long--name", true},
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
		{"", false},
		{"-edge", false},
		{"edge-", false},
		{"in_side", false},
		{"Upper", false},
		{"aéz", false},
		{"ok\n", false},
	} {
		if got := ValidCatalogName(tc.name); got != tc.want {
			t.Errorf("catalog name %q = %v, want %v", tc.name, got, tc.want)
		}
		for _, input := range []ReservationInput{
			{ProjectID: "prj00000000000000001", Name: tc.name},
			{ProjectID: "prj00000000000000001", InitialEnvironmentName: tc.name},
		} {
			want := tc.want || tc.name == ""
			if _, err := PrepareReservation(input); (err == nil) != want {
				t.Errorf("reservation input %+v: %v, want valid=%v", input, err, want)
			}
		}
	}
}

func TestConfiguredCARejectsLinkedAncestor(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("untrusted CA path originated an HTTP request")
	}))
	t.Cleanup(server.Close)
	cfg := testConfig(t, server)
	linked := filepath.Join(protectedFixtureDir(t), "linked")
	if err := os.Symlink(filepath.Dir(cfg.CAFile), linked); err != nil {
		t.Fatal(err)
	}
	cfg.CAFile = filepath.Join(linked, filepath.Base(cfg.CAFile))
	if client, err := New(cfg); err == nil || client != nil {
		t.Fatal("linked CA parent was accepted")
	}
}

func TestLostMutationResponseDoesNotReplay(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != envPath+":replaceSpec" ||
			r.Header.Get("Idempotency-Key") != testKey {
			t.Error("mutation did not send the expected method, target and key")
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error("failed to receive mutation")
		}
		w.Header().Set("X-Request-Id", testRequest)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte(`{"id":`))
	})
	op, meta, err := client.ReplaceSpec(t.Context(), &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, replaceInput(), testKey)
	if !errors.Is(err, ErrAmbiguous) || ExitCode(err) != 10 || meta.RequestID != testRequest || op != nil || calls.Load() != 1 {
		t.Fatalf("operation %t, meta %+v, error %v, calls %d", op != nil, meta, err, calls.Load())
	}
}

func TestUnconfirmedMutationResponsesAreAmbiguous(t *testing.T) {
	for _, tc := range []struct{ name, contentType, body string }{
		{"bad JSON", "application/json", `{"id":`},
		{"missing time", "application/json", `{"id":"` + testOperation + `","done":true,"response":` + testReceipt(testAddress) + `}`},
		{"forbidden metadata", "application/json", strings.Replace(envelope(testReceipt(testAddress)), `"done":true,`, `"done":true,"metadata":null,`, 1)},
		{"different address", "application/json", envelope(testReceipt(strings.ReplaceAll(testAddress, testEnv, "ien-10000000000000000")))},
		{"wrong media type", "text/plain", `success`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Request-Id", testRequest)
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = io.WriteString(w, tc.body)
			})
			op, meta, err := client.ReplaceSpec(t.Context(), &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, replaceInput(), testKey)
			if op != nil || meta.RequestID != testRequest || !errors.Is(err, ErrAmbiguous) || ExitCode(err) != 10 {
				t.Fatalf("unconfirmed mutation was not ambiguous: operation %t, meta %+v, error %v", op != nil, meta, err)
			}
		})
	}
}

func TestTypedWireMethods(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testBearer {
			t.Error("wrong authorization")
		}
		var response string
		switch r.URL.Path {
		case envPath:
			response = `{"environment":{"id":"` + testEnv + `","accountId":"acc-test","projectId":"prj-test","applicationId":"` + testApp + `","name":"demo","registration":"confirmed","createdAt":"2026-11-28T00:00:00Z"},"specState":"present","writePrecondition":"` + testBase + `","current":` + testSnapshot + `}`
		case envPath + ":validateSpec":
			if r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != "" {
				t.Error("invalid validate request")
			}
			var spec map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || spec["components"] == nil {
				t.Error("validate endpoint did not receive the raw spec")
			}
			response = `{"valid":true,"normalizationVersion":"1","spec":` + testSpec + `}`
		case envPath + ":replaceSpec":
			want, err := EncodeReplaceSpec(replaceInput())
			body, readErr := io.ReadAll(r.Body)
			if err != nil || readErr != nil || string(body) != string(want) ||
				!strings.Contains(string(body), `"values":[]`) ||
				r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != testKey {
				t.Error("replace request did not preserve canonical input or key")
			}
			response = envelope(testReceipt(testAddress))
		case "/operations/" + testOperation:
			response = envelope(testReceipt(testAddress))
		case envPath + "/status":
			if r.URL.RawQuery != "revision=11" {
				t.Errorf("unexpected status query %q", r.URL.RawQuery)
			}
			response = `{"address":` + testAddress + `,"revision":"11","desiredRevision":"12","evaluatedAt":"2026-11-28T00:00:00Z","state":"superseded","result":"superseded","nextAction":"inspect_desired_revision","diagnostics":[],"pendingRouteRetirements":0}`
		case envPath + "/specRevisions":
			if r.URL.Query().Get("pageSize") != "2" || r.URL.Query().Get("pageToken") != "opaque-page-token" {
				t.Error("wrong history pagination")
			}
			response = `{"specRevisions":[{"revision":"1","createdAt":"2026-11-28T00:00:00Z","specDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}`
		case envPath + "/specRevisions/1":
			response = testSnapshot
		default:
			t.Errorf("unexpected route %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Request-Id", testRequest)
		_, _ = fmt.Fprintln(w, response)
	})
	env, meta, err := client.GetEnvironment(t.Context(), testEnv)
	if err != nil || env.GetWritePrecondition() != testBase || meta.RequestID != testRequest {
		t.Fatalf("environment read failed: %+v, %v", meta, err)
	}
	spec, _, err := client.ValidateSpec(t.Context(), testEnv, replaceInput().Spec)
	if err != nil || !spec.GetValid() {
		t.Fatalf("validate failed: %v", err)
	}
	target := &ioriv1.EnvironmentAddress{AccountId: "acc-test", ProjectId: "prj-test", ApplicationId: testApp, EnvironmentId: testEnv}
	op, _, err := client.ReplaceSpec(t.Context(), target, replaceInput(), testKey)
	if err != nil || op.GetId() != testOperation {
		t.Fatalf("replace failed: %v", err)
	}
	persisted, _, err := client.GetOperation(t.Context(), testOperation)
	if err != nil || !proto.Equal(op, persisted) {
		t.Fatalf("operation recovery failed: %v", err)
	}
	receipt, err := DecodeReplaceSpecReceipt(persisted, target)
	if err != nil || receipt.GetRevision() != 11 {
		t.Fatalf("receipt decode failed: %v", err)
	}
	if _, err := DecodeReplaceSpecReceipt(persisted, &ioriv1.EnvironmentAddress{EnvironmentId: testEnv, ProjectId: "prj-other"}); ExitCode(err) != 1 {
		t.Fatal("accepted receipt for a different project")
	}
	status, _, err := client.GetRevisionStatus(t.Context(), testEnv, proto.Int64(11))
	if err != nil || status.GetResult() != "superseded" || status.GetDesiredRevision() != 12 {
		t.Fatalf("status failed: %v", err)
	}
	if _, _, err := client.GetSpecRevision(t.Context(), testEnv, 1); err != nil {
		t.Fatalf("history snapshot failed: %v", err)
	}
	if revisions, _, err := client.ListSpecRevisions(t.Context(), testEnv, 2, "opaque-page-token"); err != nil || len(revisions.GetSpecRevisions()) != 1 {
		t.Fatalf("history list failed: %v", err)
	}
}

func TestTypedErrorsAndSafeHeaders(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", testRequest)
		w.Header().Set("Retry-After", "12")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintln(w, `{"code":8,"message":"`+testBearer+`","details":[
			{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMITED","domain":"iori.kacho.cloud","metadata":{"nextAction":"retry_same_request","retryable":"true","token":"`+testKey+`"}},
			{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"/spec/components/0/args","reason":"FORMAT","description":"`+testBase+`"}]}
		]}`)
	})
	_, meta, err := client.GetEnvironment(t.Context(), testEnv)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != codes.ResourceExhausted ||
		apiErr.Reason != "RATE_LIMITED" || apiErr.NextAction != "retry_same_request" || !apiErr.Retryable ||
		len(apiErr.FieldViolations) != 1 || apiErr.FieldViolations[0].Field != "/spec/components/0/args" ||
		ExitCode(err) != 10 || meta.RequestID != testRequest || meta.RetryAfter != 12*time.Second {
		t.Fatalf("err %v, meta %+v", err, meta)
	}
	diagnostic := fmt.Sprintf("%+v %+v", *apiErr, meta)
	for _, secret := range []string{testBearer, testKey, testBase} {
		if strings.Contains(diagnostic, secret) {
			t.Fatal("diagnostic contains response data")
		}
	}
}

func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical
}
