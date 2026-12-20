// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

func TestBaoRoleReconcile(t *testing.T) {
	for _, tc := range []struct {
		name           string
		role           string
		existingStatus int
		casRequired    bool
		writerStatus   int
		writes         int32
		errorContains  string
	}{
		{"cold install", "iori-reader", 404, true, 204, 1, ""},
		{"concurrent creation confirmed", "envoy-reader", 404, true, 403, 1, ""},
		{"already provisioned", "envoy-reader", 200, true, 0, 0, ""},
		{"role drift", "iori-reader", 200, true, 0, 0, "audience"},
		{"ambiguous absence", "iori-reader", 404, true, 0, 0, "ambiguous HTTP 404"},
		{"token rejected", "iori-reader", 401, true, 0, 0, "HTTP 401"},
		{"rate limited", "iori-reader", 429, true, 0, 0, "HTTP 429"},
		{"permission denied on read", "iori-reader", 403, true, 0, 0, "HTTP 403"},
		{"CAS unavailable", "iori-reader", 404, false, 0, 0, "cas_required"},
		{"missing role outside writer policy", "iori-proxy-reader", 404, true, 0, 0, "HTTP 404"},
		{"missing Kaname Agent role", "kaname-signing", 404, true, 0, 0, "auth/k8s-kind/role/kaname-signing: HTTP 404"},
		{"Kaname Agent audience drift", "kaname-signing", 200, true, 0, 0, "audience"},
		{"create unconfirmed", "iori-reader", 404, true, 500, 1, "role creation HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			var created atomic.Bool
			rolePath := baoAuditTestRolePrefix + tc.role
			expected := baoAuditTestRoles[tc.role]
			auditSocket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("non-GET request sent to the read-only Agent")
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				switch r.URL.Path {
				case baoAuditTestKVPath:
					fmt.Fprintf(w, `{"data":{"cas_required":%t}}`, tc.casRequired)
				case rolePath:
					if !created.Load() && tc.existingStatus != http.StatusOK {
						w.WriteHeader(tc.existingStatus)
						if tc.name == "ambiguous absence" {
							fmt.Fprint(w, "{\"errors\":[\"upstream unavailable\"]}")
							return
						}
						if tc.existingStatus == http.StatusNotFound {
							fmt.Fprint(w, "{\"errors\":[]}")
						}
						return
					}
					data := expected.data()
					switch tc.name {
					case "role drift":
						data["audience"] = "changed"
					case "Kaname Agent audience drift":
						data["audience"] = "iori://kind/kaname-reader"
					}
					writeBaoAuditTestRole(w, data)
				default:
					serveCorrectBaoAuditTestData(w, r)
				}
			})
			writerSocket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				writes.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != rolePath || r.URL.RawQuery != "" || r.Host != "localhost" ||
					r.Header.Get("X-Vault-Request") != "true" || r.Header.Get("Content-Type") != "application/json" ||
					r.Header.Get("X-Vault-Token") != "" || r.Header.Get("X-Vault-Namespace") != "" {
					t.Error("unexpected role writer request")
				}
				want := map[string]string{
					"bound_service_account_names":      expected.account,
					"bound_service_account_namespaces": expected.namespace,
					"audience":                         expected.audience,
					"alias_name_source":                "serviceaccount_uid",
					"token_policies":                   tc.role,
					"token_no_default_policy":          "true",
					"token_ttl":                        "300s",
					"token_max_ttl":                    "300s",
					"token_type":                       "batch",
				}
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || !maps.Equal(body, want) {
					t.Error("incorrect role writer parameters")
				}
				if tc.writerStatus == http.StatusNoContent || tc.writerStatus == http.StatusForbidden {
					created.Store(true)
				}
				if tc.writerStatus == 0 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(tc.writerStatus)
			})
			auditor, writer := newAuditAgentClient(auditSocket), newAuditAgentClient(writerSocket)
			defer auditor.CloseIdleConnections()
			defer writer.CloseIdleConnections()
			err := auditBaoFoundation(t.Context(), testAuditSession(auditor), testAgentRoleWriter(writer), unifiedKindPKIProfile)
			if tc.errorContains == "" {
				if err != nil {
					t.Fatal(err)
				}
				if err := auditBaoFoundation(t.Context(), testAuditSession(auditor), testAgentRoleWriter(writer), unifiedKindPKIProfile); err != nil {
					t.Fatalf("role verification on a second pass failed: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.errorContains) {
				t.Fatalf("expected %q, got %v", tc.errorContains, err)
			}
			if got := writes.Load(); got != tc.writes {
				t.Fatalf("got %d role writes, want %d", got, tc.writes)
			}
		})
	}
}

func checkOpenBaoFoundationRoleWriter(t *testing.T, ctx context.Context, bao baoClient, root string) {
	t.Helper()
	writer := foundationRoleWriter()
	tokenRequest := fmt.Appendf(nil, `{"policies":[%q],"no_default_policy":true,"ttl":"1m","type":"batch"}`, writer.Name)
	var token struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := bao.call(ctx, http.MethodPost, "auth/token/create", root, tokenRequest, &token); err != nil {
		t.Fatal(err)
	}
	if token.Auth.ClientToken == "" {
		t.Fatal("OpenBao did not issue the scoped role writer token")
	}
	expectHTTPError := func(t *testing.T, method, path, credential string, body []byte, status int) {
		t.Helper()
		err := bao.call(ctx, method, path, credential, body, nil)
		if err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf("HTTP %d", status)) {
			t.Fatalf("%s %s: want HTTP %d, got %v", method, path, status, err)
		}
	}
	for _, role := range foundationConsumerRoles() {
		t.Run(role.Name, func(t *testing.T) {
			path := role.Path()
			expectHTTPError(t, http.MethodGet, path, root, nil, http.StatusNotFound)
			exact := foundationRoleCreateParameters(role)
			for field, value := range map[string]string{"audience": "", "token_policies": "default"} {
				wrong := maps.Clone(exact)
				if value == "" {
					delete(wrong, field)
				} else {
					wrong[field] = value
				}
				body, err := json.Marshal(wrong)
				if err != nil {
					t.Fatal(err)
				}
				expectHTTPError(t, http.MethodPost, path, token.Auth.ClientToken, body, http.StatusForbidden)
			}
			body, err := json.Marshal(exact)
			if err != nil {
				t.Fatal(err)
			}
			if err := bao.call(ctx, http.MethodPost, path, token.Auth.ClientToken, body, nil); err != nil {
				t.Fatal(err)
			}
			expectHTTPError(t, http.MethodPost, path, token.Auth.ClientToken, body, http.StatusForbidden)
			expectHTTPError(t, http.MethodGet, path, token.Auth.ClientToken, nil, http.StatusForbidden)

			var reply struct {
				Data json.RawMessage `json:"data"`
			}
			if err := bao.call(ctx, http.MethodGet, path, root, nil, &reply); err != nil {
				t.Fatal(err)
			}
			actual, err := nativecreate.DecodeObject(reply.Data)
			if err != nil {
				t.Fatal(err)
			}
			expected := baoAuditRole{role: role, audience: role.Audience(), ttl: FoundationTokenTTLSeconds}
			if fields := expected.differentFields(actual); len(fields) != 0 {
				t.Fatalf("unexpected role fields: %v", fields)
			}
		})
	}
	expectHTTPError(t, http.MethodGet, FoundationKVConfigPath, token.Auth.ClientToken, nil, http.StatusForbidden)
	expectHTTPError(t, http.MethodPost, writer.Path(), token.Auth.ClientToken, []byte("{}"), http.StatusForbidden)
}

func testAgentRoleWriter(client *http.Client) foundationRoleCreator {
	return func(ctx context.Context, path string, parameters map[string]string) error {
		return createBaoFoundationRoleWithParameters(ctx, client, path, parameters)
	}
}

func createBaoFoundationRoleWithParameters(ctx context.Context, writer *http.Client, path string, parameters map[string]string) error {
	body, err := json.Marshal(parameters)
	if err != nil {
		return fmt.Errorf("OpenBao foundation %s: unable to encode role", path)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("OpenBao foundation %s: invalid create request", path)
	}
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := writer.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("OpenBao foundation %s: writer Agent request failed", path)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenBao foundation %s: role creation HTTP %d", path, response.StatusCode)
	}
	return nil
}
