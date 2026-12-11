// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testVersionsPath = "acc/proj/ien-0123456789abcdefg/secret/ise-0123456789abcdefg"
	testIntentID     = "ior0123456789abcdefg"
	testMetadata     = `"metadata":{"version":1,"destroyed":false,"deletion_time":""}`
)

var (
	testDigest = strings.Repeat("a", 64)
	testPolicy = "iori-p1-" + testDigest
	testNonce  = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
)

type issuerFunc func(context.Context, GrantRequest) (Grant, error)

func (f issuerFunc) Issue(ctx context.Context, request GrantRequest) (Grant, error) {
	return f(ctx, request)
}

func grantFor(request GrantRequest) Grant {
	if request.Endpoint.AuthMode == AuthKanameJWT {
		return Grant{Request: request, Mode: AuthKanameJWT, JWT: "jwt." + request.AttemptID + ".sig", ExpiresAt: request.Deadline}
	}
	return Grant{
		Request: request, Role: "iori-r1-" + testDigest, Policy: testPolicy, JWT: "jwt." + request.AttemptID + ".sig",
		ExpiresAt: request.Deadline, MaxTokenTTL: MaxTokenTTLSeconds,
	}
}

func testClient(t *testing.T, handler http.HandlerFunc, issuer GrantIssuer) *Client {
	t.Helper()
	return testClientWithMode(t, "", handler, issuer)
}

func testClientWithMode(t *testing.T, mode AuthMode, handler http.HandlerFunc, issuer GrantIssuer) *Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	endpoint := Endpoint{Origin: server.URL, KVMount: "kv", Namespace: "installation/iori", AuthMode: mode}
	if mode == "" {
		endpoint.JWTMount = "jwt/iori"
	}
	client, err := New(Config{Endpoint: endpoint, Timeout: 3 * time.Second, RootCAs: pool}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func testLogin(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path != "/v1/auth/jwt/iori/login" {
		return false
	}
	if r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != "" ||
		r.Header.Get("X-Vault-Namespace") != "installation/iori" || r.URL.RawQuery != "" {
		t.Error("unexpected JWT login request")
	}
	grant := struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}{}
	if json.NewDecoder(r.Body).Decode(&grant) != nil || grant.Role != "iori-r1-"+testDigest ||
		!strings.HasPrefix(grant.JWT, "jwt.") || !strings.HasSuffix(grant.JWT, ".sig") {
		t.Error("unexpected login payload")
	}
	fmt.Fprintf(w, `{"auth":{"client_token":%q,"policies":[%q],"token_type":"service","lease_duration":5,"num_uses":1}}`,
		"token-"+grant.JWT, testPolicy)
	return true
}

func versionTarget() Target {
	return Target{AccountID: "acc", ProjectID: "proj", ApplicationID: "iap-0123456789abcdefg",
		EnvironmentID: "ien-0123456789abcdefg", Kind: KindSecret, ResourceID: "ise-0123456789abcdefg", Version: 1}
}

func requestAccess(rpc string, expectedVersion int64, intentID string) Access {
	return Access{Actor: access.Actor{SubjectID: "user:original", ClientID: "portal"},
		RPC: rpc, ExpectedVersion: expectedVersion, IntentID: intentID,
		RegistrationSourceVersion: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)}
}

func TestImmutableOperations(t *testing.T) {
	t.Run("JWT login", func(t *testing.T) { testImmutableOperations(t, "") })
	t.Run("direct Kaname JWT", func(t *testing.T) { testImmutableOperations(t, AuthKanameJWT) })
}

func testImmutableOperations(t *testing.T, mode AuthMode) {
	t.Helper()
	marker, err := MarkerName(testNonce)
	if err != nil {
		t.Fatal(err)
	}
	created := requestAccess(ioriv1.SecretService_Create_FullMethodName, 0, testIntentID)
	deleted := requestAccess(ioriv1.SecretService_Delete_FullMethodName, 1, testIntentID)
	read := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
	reference := requestAccess(ioriv1.EnvironmentService_ValidateSpec_FullMethodName, 0, "")
	target := versionTarget()
	readTarget := target
	readTarget.Version = 2
	retire := target
	retire.RetireOperationID = testIntentID

	var mu sync.Mutex
	issued := make(map[string]GrantRequest)
	used := make(map[string]bool)
	var purposes []Purpose
	client := testClientWithMode(t, mode, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if mode == "" && testLogin(t, w, r) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		token := r.Header.Get("X-Vault-Token")
		grant, found := issued[token]
		if !found || used[token] {
			t.Error("data request reused or lacked its grant")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		used[token] = true
		expectedPath := testVersionsPath + "/1"
		if grant.Target.RetireOperationID != "" {
			expectedPath = testVersionsPath + "/retire/1/" + testIntentID
		}
		if grant.Operation == OperationDataRead || grant.Purpose == PurposeReference {
			expectedPath = testVersionsPath + "/2"
		}
		expectedQuery := ""
		if mode == AuthKanameJWT && grant.Operation != OperationCASCreate {
			expectedQuery = "version=1"
		}
		if grant.Access.Actor.SubjectID != "user:original" || grant.Path != expectedPath ||
			r.Header.Get("X-Vault-Namespace") != "installation/iori" || r.URL.RawQuery != expectedQuery ||
			r.Header.Get("X-Vault-Forward") != "" {
			t.Error("unexpected operation identity or path")
		}
		switch grant.Operation {
		case OperationCASCreate:
			if r.Method != http.MethodPost || r.URL.Path != "/v1/kv/data/"+expectedPath ||
				grant.MarkerDigest != markerDigest(marker) {
				t.Error("unexpected write request")
			}
			var payload struct {
				Options map[string]int
				Data    map[string]string
			}
			want := map[string]string{marker: markerValue}
			if grant.Target.RetireOperationID == "" {
				want["KEY"] = "value"
				want["EMPTY"] = ""
			}
			if json.NewDecoder(r.Body).Decode(&payload) != nil || !maps.Equal(payload.Options, map[string]int{"cas": 0}) ||
				!maps.Equal(payload.Data, want) {
				t.Error("unexpected CAS write document")
			}
			fmt.Fprint(w, `{"data":{"version":1,"destroyed":false,"deletion_time":""}}`)
		case OperationSubkeysRead:
			if r.Method != http.MethodGet || r.URL.Path != "/v1/kv/subkeys/"+expectedPath {
				t.Error("unexpected subkeys request")
			}
			if grant.Purpose == PurposeRecover && grant.MarkerDigest != markerDigest(marker) {
				t.Error("recovery grant omitted the marker digest")
			}
			if grant.Target.RetireOperationID != "" {
				fmt.Fprintf(w, `{"data":{"subkeys":{%q:null},%s}}`, marker, testMetadata)
				return
			}
			fmt.Fprintf(w, `{"data":{"subkeys":{"KEY":null,"EMPTY":null,%q:null},%s}}`, marker, testMetadata)
		case OperationDataRead:
			if r.Method != http.MethodGet || r.URL.Path != "/v1/kv/data/"+expectedPath {
				t.Error("unexpected values request")
			}
			fmt.Fprintf(w, `{"data":{"data":{"KEY":"value","EMPTY":"",%q:%q},%s}}`, marker, markerValue, testMetadata)
		}
	}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
		mu.Lock()
		defer mu.Unlock()
		grant := grantFor(request)
		token := grant.JWT
		if mode == "" {
			token = "token-" + token
		}
		if _, found := issued[token]; found || !jwsv1.ValidJTI(request.AttemptID) {
			t.Error("invalid or reused attempt ID")
		}
		issued[token] = request
		purposes = append(purposes, request.Purpose)
		return grant, nil
	}))

	ctx := context.Background()
	if err := client.Write(ctx, created, target, testNonce, map[string]string{"KEY": "value", "EMPTY": ""}); err != nil {
		t.Fatal(err)
	}
	if err := client.Confirm(ctx, created, target, testNonce, []string{"EMPTY", "KEY"}); err != nil {
		t.Fatal(err)
	}
	err = client.Confirm(ctx, created, target, testNonce, []string{"EMPTY", "WRONG"})
	if !errors.Is(err, ErrMarkerMismatch) {
		t.Fatalf("changed key set: %v", err)
	}
	for _, key := range []string{"KEY", "MISSING"} {
		found, err := client.HasKey(ctx, reference, readTarget, key)
		if err != nil || found != (key == "KEY") {
			t.Fatalf("key lookup for %q: %t, %v", key, found, err)
		}
	}
	values, err := client.Read(ctx, read, readTarget)
	if err != nil || !maps.Equal(values, map[string]string{"KEY": "value", "EMPTY": ""}) {
		t.Fatalf("unexpected values response: %v", err)
	}
	if err := client.Write(ctx, deleted, retire, testNonce, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Confirm(ctx, deleted, retire, testNonce, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []Purpose{PurposeWrite, PurposeRecover, PurposeRecover, PurposeReference, PurposeReference, PurposeRead,
		PurposeWrite, PurposeRecover}
	if !slices.Equal(purposes, want) || len(used) != len(want) {
		t.Fatalf("operation/grant sequence: %v", purposes)
	}
}

func TestVaultResponseOutcomes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		write  bool
		want   error
	}{
		{"compare-and-set rejected", 400, `{"errors":["check-and-set parameter did not match the current version"]}`,
			true, ErrCASConflict},
		{"unknown write rejection", 400, `{"errors":["private rejected value"]}`, true, ErrUnavailable},
		{"forbidden write remains unresolved", 403, `{"errors":["private rejected value"]}`, true, ErrUnavailable},
		{"invalid successful write remains unresolved", 200, `{"data":{"version":2}}`, true, ErrUnavailable},
		{"authoritative absence", 404, `{"errors":[]}`, false, ErrNotFound},
		{"unsupported route", 404, `{"errors":["unsupported path"]}`, false, ErrUnavailable},
		{"deleted backend version", 404, `{"data":{"subkeys":null}}`, false, ErrUnavailable},
		{"duplicate fields", 404, `{"errors":["missing route"],"errors":[]}`, false, ErrUnavailable},
		{"oversized error", 503, `{"errors":["` + strings.Repeat("x", maxErrorBytes) + `"]}`, false, ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var operations atomic.Int32
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if testLogin(t, w, r) {
					return
				}
				operations.Add(1)
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
				return grantFor(request), nil
			}))
			ctx := context.Background()
			scope := requestAccess(ioriv1.SecretService_Create_FullMethodName, 0, testIntentID)
			var err error
			if tc.write {
				err = client.Write(ctx, scope, versionTarget(), testNonce, map[string]string{"KEY": "private value"})
			} else {
				err = client.Confirm(ctx, scope, versionTarget(), testNonce, []string{"KEY"})
			}
			if err != tc.want || operations.Load() != 1 {
				t.Fatalf("error %v, requests %d", err, operations.Load())
			}
		})
	}
}

func TestVaultRedirectGrantBindingAndTLS(t *testing.T) {
	ctx := context.Background()
	actor := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
	var forwarded atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer foreign.Close()
	var operations atomic.Int32
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if testLogin(t, w, r) {
			return
		}
		operations.Add(1)
		http.Redirect(w, r, foreign.URL+"/next", http.StatusTemporaryRedirect)
	}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
		return grantFor(request), nil
	}))
	_, err := client.Read(ctx, actor, versionTarget())
	if err != ErrUnavailable || forwarded.Load() != 0 || operations.Load() != 1 {
		t.Fatalf("redirect outcome: %v, upstream %d, foreign %d", err, operations.Load(), forwarded.Load())
	}
	mismatched := testClient(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("mismatched grant reached Vault")
	}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
		request.Target.Version++
		return grantFor(request), nil
	}))
	if _, err := mismatched.Read(ctx, actor, versionTarget()); err != ErrUnavailable {
		t.Fatalf("mismatched grant: %v", err)
	}
	untrusted, err := New(Config{Endpoint: Endpoint{Origin: foreign.URL, KVMount: "kv", JWTMount: "jwt"},
		Timeout: time.Second, RootCAs: x509.NewCertPool()},
		issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) { return grantFor(request), nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Read(ctx, actor, versionTarget()); err != ErrUnavailable || forwarded.Load() != 0 {
		t.Fatalf("untrusted TLS outcome: %v", err)
	}
	revoked := testClient(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("revoked actor reached Vault")
	}, issuerFunc(func(_ context.Context, _ GrantRequest) (Grant, error) {
		return Grant{}, fmt.Errorf("private source credential: %w", access.ErrUnauthenticated)
	}))
	if _, err := revoked.Read(ctx, actor, versionTarget()); err != access.ErrUnauthenticated {
		t.Fatalf("revoked actor: %v", err)
	}
}

func TestDirectVaultRejectsWithoutAnotherRequest(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
	}{
		{"forbidden", http.StatusForbidden},
		{"redirect", http.StatusTemporaryRedirect},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			client := testClientWithMode(t, AuthKanameJWT, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != "/v1/kv/data/"+testVersionsPath+"/1" ||
					r.URL.RawQuery != "version=1" || !strings.HasPrefix(r.Header.Get("X-Vault-Token"), "jwt.") {
					t.Error("unexpected request after direct JWT access")
				}
				w.Header().Set("Location", "/other")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				fmt.Fprint(w, `{"errors":["private error detail"]}`)
			}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
				return grantFor(request), nil
			}))
			actor := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
			if _, err := client.Read(t.Context(), actor, versionTarget()); err != ErrUnavailable || requests.Load() != 1 {
				t.Fatalf("error %v, requests %d", err, requests.Load())
			}
		})
	}
}

func TestDirectVaultAcceptsOnlyAbsentOrNullAuth(t *testing.T) {
	marker, err := MarkerName(testNonce)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, auth string
		want       error
	}{
		{"absent", "", nil},
		{"null", `,"auth":null`, nil},
		{"issued token", `,"auth":{"client_token":"unexpected-server-token"}`, ErrUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			client := testClientWithMode(t, AuthKanameJWT, func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"data":{"data":{"key":"value",%q:%q},%s}%s}`, marker, markerValue, testMetadata, tt.auth)
			}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
				return grantFor(request), nil
			}))
			values, err := client.Read(t.Context(), requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, ""), versionTarget())
			if err != tt.want || requests.Load() != 1 ||
				(tt.want == nil && values["key"] != "value") || (tt.want != nil && len(values) != 0) {
				t.Fatalf("value response mismatch, error %v, requests %d", err, requests.Load())
			}
		})
	}
}

func TestVaultRejectsIncompatibleEndpointAuthMode(t *testing.T) {
	for _, tt := range []struct {
		name  string
		mode  AuthMode
		mount string
	}{
		{"unknown mode", "unknown", "jwt/iori"},
		{"direct mode with login mount", AuthKanameJWT, "jwt/iori"},
		{"login mode without mount", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			endpoint := Endpoint{Origin: "https://vault.example", KVMount: "kv", JWTMount: tt.mount, AuthMode: tt.mode}
			if err := endpoint.Validate(); err == nil {
				t.Fatal("accepted incompatible endpoint authentication mode")
			}
		})
	}
}

func TestDirectVaultRequiresExplicitTrust(t *testing.T) {
	endpoint := Endpoint{Origin: "https://vault.example", KVMount: "kv", AuthMode: AuthKanameJWT}
	issuer := issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
		return grantFor(request), nil
	})
	for _, roots := range []*x509.CertPool{nil, x509.NewCertPool()} {
		if client, err := New(Config{Endpoint: endpoint, RootCAs: roots, Timeout: time.Second}, issuer); err == nil || client != nil {
			t.Fatal("direct access accepted missing explicit HTTPS trust")
		}
	}
}

func TestVaultRejectsInvalidGrantsBeforeNetwork(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mode   AuthMode
		change func(*Grant)
	}{
		{"direct endpoint with login grant", AuthKanameJWT, func(grant *Grant) {
			grant.Mode = ""
			grant.Role, grant.Policy, grant.MaxTokenTTL = "iori-r1-"+testDigest, testPolicy, MaxTokenTTLSeconds
		}},
		{"login endpoint with direct grant", "", func(grant *Grant) {
			grant.Mode = AuthKanameJWT
			grant.MaxTokenTTL = 0
		}},
		{"direct grant with login lifetime", AuthKanameJWT, func(grant *Grant) { grant.MaxTokenTTL = MaxTokenTTLSeconds }},
		{"expired direct grant", AuthKanameJWT, func(grant *Grant) { grant.ExpiresAt = grant.Request.StartedAt }},
		{"invalid direct JWT", AuthKanameJWT, func(grant *Grant) { grant.JWT = "jwt..sig" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := testClientWithMode(t, tt.mode, func(_ http.ResponseWriter, _ *http.Request) {
				t.Error("invalid grant reached Vault")
			}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) {
				grant := grantFor(request)
				tt.change(&grant)
				return grant, nil
			}))
			actor := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
			if _, err := client.Read(t.Context(), actor, versionTarget()); err != ErrUnavailable {
				t.Fatalf("invalid grant result: %v", err)
			}
		})
	}
}

func TestVaultRejectsBroaderLoginTokens(t *testing.T) {
	cases := []struct {
		name     string
		policies string
		extra    string
		lease    int
	}{
		{"default policy", fmt.Sprintf(`[%q,"default"]`, testPolicy), `"num_uses":1`, 5},
		{"identity policy", fmt.Sprintf(`[%q]`, testPolicy), `"identity_policies":["additional"],"num_uses":1`, 5},
		{"multiple uses", fmt.Sprintf(`[%q]`, testPolicy), `"num_uses":2`, 5},
		{"overlong lease", fmt.Sprintf(`[%q]`, testPolicy), `"num_uses":1`, 6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/auth/jwt/iori/login" {
					t.Error("overprivileged token reached KV")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"auth":{"client_token":"test-token","policies":%s,"token_type":"service","lease_duration":%d,%s}}`,
					tc.policies, tc.lease, tc.extra)
			}, issuerFunc(func(_ context.Context, request GrantRequest) (Grant, error) { return grantFor(request), nil }))
			actor := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
			if _, err := client.Read(context.Background(), actor, versionTarget()); err != ErrUnavailable {
				t.Fatalf("unexpected login result: %v", err)
			}
		})
	}
}
