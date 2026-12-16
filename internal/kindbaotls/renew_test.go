// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindbaotls

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRenewalRoutesAndCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body, forwarded string
		status                              int
	}{
		{"health", "GET", healthPath, "", "", http.StatusOK},
		{"login", "POST", loginPath, `{"jwt":"jwt-fixture","role":"bao-openbao-server","extra":"discarded"}`,
			`{"role":"bao-openbao-server","jwt":"jwt-fixture"}`, http.StatusOK},
		{"sign", "POST", signPath, `{"csr":"fixture"}`, `{"csr":"fixture"}`, http.StatusOK},
		{"health operation", "POST", healthPath, "", "", http.StatusNotFound},
		{"other role", "POST", loginPath, `{"role":"bao-native-admission-client","jwt":"jwt-fixture"}`, "", http.StatusForbidden},
		{"missing JWT", "POST", loginPath, `{"role":"bao-openbao-server"}`, "", http.StatusForbidden},
		{"other issuer", "POST", "/v1/pki-native-admission-client/sign/native-admission-client", "", "", http.StatusNotFound},
		{"KV", "GET", "/v1/platform-secrets/data/prt-kaname", "", "", http.StatusNotFound},
		{"Shamir", "POST", "/v1/sys/unseal", "", "", http.StatusNotFound},
		{"rewritten path", "GET", "/v1/sys/%68ealth", "", "", http.StatusNotFound},
		{"health status override", "GET", healthPath + "?sealedcode=200", "", "", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			handler := renewalHandler(testTransport(func(r *http.Request) (*http.Response, error) {
				called = true
				if r.URL.String() != kindidentity.OpenBaoBootstrapOrigin+tc.path || r.Method != tc.method {
					t.Fatal("unexpected OpenBao upstream route")
				}
				if r.Header.Get("X-Vault-Namespace") != "" || r.Header.Get("Authorization") != "" {
					t.Fatal("forwarded a requester-supplied administrative header")
				}
				if (r.Header.Get("X-Vault-Token") == "fixture-token") != (tc.path == signPath) {
					t.Fatal("incorrect credential forwarding")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tc.forwarded {
					t.Fatal("unexpected forwarded payload")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}))
			request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			request.Header.Set("X-Vault-Token", "fixture-token")
			request.Header.Set("X-Vault-Namespace", "foreign")
			request.Header.Set("Authorization", "Bearer discarded")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tc.status || called != (tc.status == http.StatusOK) {
				t.Fatalf("got status %v and upstream called %t", recorder.Code, called)
			}
		})
	}
}
