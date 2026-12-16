// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	baoAuditTestKVPath     = "/v1/platform-secrets/config"
	baoAuditTestRolePrefix = "/v1/auth/k8s-kind/role/"
	baoAuditTestReaderPath = baoAuditTestRolePrefix + "iori-reader"
)

func TestBaoFoundationAuditReadsOnlyApprovedConfiguration(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "BAO_ADDR", "BAO_AGENT_ADDR", "VAULT_ADDR", "BAO_TOKEN", "VAULT_TOKEN"} {
		t.Setenv(name, "http://unexpected.invalid")
	}
	var mu sync.Mutex
	seen := make(map[string]int)
	socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Host != "localhost" || r.URL.RawQuery != "" || r.ContentLength != 0 ||
			r.Header.Get("X-Vault-Request") != "true" || r.Header.Get("Cache-Control") != "no-store" {
			t.Error("unexpected audit request")
		}
		for _, name := range []string{"Authorization", "X-Vault-Token", "X-Vault-Namespace", "Cookie"} {
			if r.Header.Get(name) != "" {
				t.Errorf("unexpected request header %s", name)
			}
		}
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "unused", Value: "test-cookie", Path: "/"})
		if r.URL.Path == baoAuditTestKVPath {
			fmt.Fprint(w, `{"data":{"cas_required":true,"max_versions":0,"metadata_cas_required":false,"delete_version_after":"0s"}}`)
			return
		}
		role, ok := baoAuditTestRoles[strings.TrimPrefix(r.URL.Path, baoAuditTestRolePrefix)]
		if !ok || !strings.HasPrefix(r.URL.Path, baoAuditTestRolePrefix) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeBaoAuditTestRole(w, role.data())
	})
	if err := auditBaoFoundation(t.Context(), socket); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 25 || seen[baoAuditTestKVPath] != 1 {
		t.Fatalf("unexpected audited paths %v", seen)
	}
	for name := range baoAuditTestRoles {
		if seen[baoAuditTestRolePrefix+name] != 1 {
			t.Errorf("expected one read of role %s", name)
		}
	}
}

func TestBaoFoundationAuditRejectsRoleDrift(t *testing.T) {
	for _, tc := range []struct {
		field string
		value any
	}{
		{"bound_service_account_names", []string{"iori-api", "another-account"}},
		{"bound_service_account_namespaces", []string{"*"}},
		{"bound_service_account_namespace_selector", "{matchLabels: {team: private-response}}"},
		{"audience", ""},
		{"alias_name_source", "serviceaccount_name"},
		{"token_policies", []string{"iori-reader", "private-response"}},
		{"token_type", "service"},
		{"token_no_default_policy", false},
		{"token_ttl", 3600},
		{"token_max_ttl", "300"},
		{"token_explicit_max_ttl", nil},
		{"token_period", 300},
		{"token_num_uses", 1},
		{"token_bound_cidrs", []string{"10.0.0.0/8"}},
		{"token_strictly_bind_ip", true},
	} {
		t.Run(tc.field, func(t *testing.T) {
			data := baoAuditTestRoles["iori-reader"].data()
			data[tc.field] = tc.value
			socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == baoAuditTestReaderPath {
					writeBaoAuditTestRole(w, data)
					return
				}
				serveCorrectBaoAuditTestData(w, r)
			})
			err := auditBaoFoundation(t.Context(), socket)
			if err == nil || !strings.Contains(err.Error(), "auth/k8s-kind/role/iori-reader") ||
				!strings.Contains(err.Error(), tc.field) || strings.Contains(err.Error(), "private-response") {
				t.Fatalf("unexpected role audit result %v", err)
			}
		})
	}
}

func TestBaoFoundationAuditRejectsKVDriftAndUnreadableConfig(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		body   string
		reason string
	}{
		{"CAS disabled", 200, `{"data":{"cas_required":false}}`, "cas_required"},
		{"CAS absent", 200, `{"data":{}}`, "cas_required"},
		{"CAS wrong type", 200, `{"data":{"cas_required":"true"}}`, "cas_required"},
		{"missing role", 404, `{"errors":["private-response"]}`, "HTTP 404"},
		{"denied", 403, `{"errors":["private-response"]}`, "HTTP 403"},
		{"redirect", 307, `{"errors":["private-response"]}`, "HTTP 307"},
		{"malformed", 200, `{"data":"private-response"}`, "invalid Agent response"},
		{"trailing JSON", 200, `{"data":{"cas_required":true}}{}`, "invalid Agent response"},
		{"duplicate field", 200, `{"data":{"cas_required":false,"cas_required":true}}`, "invalid Agent response"},
		{"unexpected auth", 200, `{"data":{"cas_required":true},"auth":{"client_token":"private-response"}}`, "invalid Agent response"},
		{"oversize", 200, `{"data":{"cas_required":true}}` + strings.Repeat(" ", baoAuditMaxBodyBytes), "invalid Agent response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := baoAuditTestKVPath
			if tc.code == http.StatusNotFound {
				path = baoAuditTestReaderPath
			}
			socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/private-response" {
					t.Error("followed the Agent redirect")
				}
				if r.URL.Path != path {
					serveCorrectBaoAuditTestData(w, r)
					return
				}
				if tc.code == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "http://unexpected.invalid/private-response")
				}
				w.WriteHeader(tc.code)
				fmt.Fprint(w, tc.body)
			})
			err := auditBaoFoundation(t.Context(), socket)
			if err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(path, "/v1/")) ||
				!strings.Contains(err.Error(), tc.reason) || strings.Contains(err.Error(), "private-response") {
				t.Fatalf("unexpected config audit result %v", err)
			}
		})
	}
}

func TestBaoFoundationAuditHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != baoAuditTestKVPath {
			t.Error("continued auditing after cancellation")
		}
		cancel()
		<-r.Context().Done()
	})
	if err := auditBaoFoundation(ctx, socket); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

type baoAuditTestRole struct {
	name, account, namespace, audience string
	ttl                                int
}

var baoAuditTestRoles = map[string]baoAuditTestRole{
	"iori-reader":                        {"iori-reader", "iori-api", "prt-iori", "iori://kind/iori-reader", 300},
	"iori-initializer":                   {"iori-initializer", "iori-api-initializer", "prt-iori", "iori://kind/iori-initializer", 300},
	"kaname-reader":                      {"kaname-reader", "kaname", "prt-kaname", "iori://kind/kaname-reader", 300},
	"kaname-initializer":                 {"kaname-initializer", "kaname-initializer", "prt-kaname", "iori://kind/kaname-initializer", 300},
	"envoy-reader":                       {"envoy-reader", "envoy-gateway", "prt-envoy", "iori://kind/envoy-reader", 300},
	"envoy-initializer":                  {"envoy-initializer", "envoy-gateway-initializer", "prt-envoy", "iori://kind/envoy-initializer", 300},
	"iori-proxy-reader":                  {"iori-proxy-reader", "iori-proxy", "prt-iori", "iori://kind/iori-proxy-reader", 300},
	"bao-kaname-server":                  {"bao-kaname-server", "bao-kaname-server", "prt-kaname", "vault://prt-kaname/bao-kaname-server", 60},
	"bao-kaname-internal":                {"bao-kaname-internal", "bao-kaname-internal", "prt-iori", "vault://prt-iori/bao-kaname-internal", 60},
	"bao-kaname-login-edge":              {"bao-kaname-login-edge", "bao-kaname-login-edge", "prt-kaname", "vault://prt-kaname/bao-kaname-login-edge", 60},
	"bao-iori-server":                    {"bao-iori-server", "bao-iori-server", "prt-iori", "vault://prt-iori/bao-iori-server", 60},
	"bao-openbao-server":                 {"bao-openbao-server", "bao-openbao-server", "prt-openbao", "vault://prt-openbao/bao-openbao-server", 60},
	"bao-kaname-bootstrap-signer":        {"bao-kaname-bootstrap-signer", "bao-kaname-bootstrap-signer", "prt-kaname", "vault://prt-kaname/bao-kaname-bootstrap-signer", 60},
	"bao-kaname-client":                  {"bao-kaname-client", "bao-kaname-client", "prt-kaname", "vault://prt-kaname/bao-kaname-client", 60},
	"bao-kaname-bootstrap-seeder":        {"bao-kaname-bootstrap-seeder", "bao-kaname-bootstrap-seeder", "prt-kaname", "vault://prt-kaname/bao-kaname-bootstrap-seeder", 60},
	"bao-kaname-mailbox":                 {"bao-kaname-mailbox", "bao-kaname-mailbox", "prt-kaname", "vault://prt-kaname/bao-kaname-mailbox", 60},
	"bao-kaname-registration-reader":     {"bao-kaname-registration-reader", "bao-kaname-registration-reader", "prt-iori", "vault://prt-iori/bao-kaname-registration-reader", 60},
	"bao-iori-api-public-edge":           {"bao-iori-api-public-edge", "bao-iori-api-public-edge", "prt-iori", "vault://prt-iori/bao-iori-api-public-edge", 60},
	"bao-iori-api-private-edge":          {"bao-iori-api-private-edge", "bao-iori-api-private-edge", "prt-iori", "vault://prt-iori/bao-iori-api-private-edge", 60},
	"bao-iori-api-projection-edge":       {"bao-iori-api-projection-edge", "bao-iori-api-projection-edge", "prt-iori", "vault://prt-iori/bao-iori-api-projection-edge", 60},
	"bao-iori-api-vault-edge":            {"bao-iori-api-vault-edge", "bao-iori-api-vault-edge", "prt-iori", "vault://prt-iori/bao-iori-api-vault-edge", 60},
	"bao-iori-workload-delivery-edge":    {"bao-iori-workload-delivery-edge", "bao-iori-workload-delivery-edge", "prt-iori", "vault://prt-iori/bao-iori-workload-delivery-edge", 60},
	"bao-iori-vault-workload-guard-edge": {"bao-iori-vault-workload-guard-edge", "bao-iori-vault-workload-guard-edge", "prt-iori", "vault://prt-iori/bao-iori-vault-workload-guard-edge", 60},
	"bao-iori-vault-route-edge":          {"bao-iori-vault-route-edge", "bao-iori-vault-route-edge", "prt-iori", "vault://prt-iori/bao-iori-vault-route-edge", 60},
}

func (r baoAuditTestRole) data() map[string]any {
	return map[string]any{
		"bound_service_account_names":              []string{r.account},
		"bound_service_account_namespaces":         []string{r.namespace},
		"bound_service_account_namespace_selector": "",
		"audience":                r.audience,
		"alias_name_source":       "serviceaccount_uid",
		"token_policies":          []string{r.name},
		"token_no_default_policy": true,
		"token_ttl":               r.ttl,
		"token_max_ttl":           r.ttl,
		"token_type":              "batch",
		"token_bound_cidrs":       []string{},
		"token_explicit_max_ttl":  0,
		"token_period":            0,
		"token_num_uses":          0,
		"token_strictly_bind_ip":  false,
	}
}

func writeBaoAuditTestRole(w http.ResponseWriter, data map[string]any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "auth": nil, "warnings": nil})
}

func serveCorrectBaoAuditTestData(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == baoAuditTestKVPath {
		fmt.Fprint(w, `{"data":{"cas_required":true}}`)
		return
	}
	role, ok := baoAuditTestRoles[strings.TrimPrefix(r.URL.Path, baoAuditTestRolePrefix)]
	if !ok || !strings.HasPrefix(r.URL.Path, baoAuditTestRolePrefix) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	writeBaoAuditTestRole(w, role.data())
}

func serveBaoAuditTestAgent(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			handler(w, r)
		}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	return socket
}
