// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	baoAuditTestKVPath     = "/v1/platform-secrets/config"
	baoAuditTestRolePrefix = "/v1/auth/k8s-kind/role/"
	baoAuditTestReaderPath = baoAuditTestRolePrefix + "iori-reader"
)

func auditBaoTestSocket(ctx context.Context, socket string) error {
	client := newAuditAgentClient(socket)
	defer client.CloseIdleConnections()
	return auditBaoFoundation(ctx, testAuditSession(client), nil, unifiedKindPKIProfile)
}

func TestFoundationAuditRequiresLiveSession(t *testing.T) {
	socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("missing or expired audit token reached OpenBao")
		w.WriteHeader(http.StatusUnauthorized)
	})
	client := newAuditAgentClient(socket)
	defer client.CloseIdleConnections()
	empty, expired := testAuditSession(client), testAuditSession(client)
	empty.token = ""
	expired.until = time.Now().Add(-time.Second)
	for _, s := range []platformKubernetesSession{empty, expired, {}} {
		if _, err := readBaoAudit(t.Context(), s, FoundationKVConfigPath); !errors.Is(err, errBaoAuditUnavailable) {
			t.Fatal("invalid session was not rejected")
		}
	}
}

func TestBaoFoundationAuditReadsOnlyApprovedConfiguration(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "BAO_ADDR", "BAO_AGENT_ADDR", "VAULT_ADDR", "BAO_TOKEN", "VAULT_TOKEN"} {
		t.Setenv(name, "http://unexpected.invalid")
	}
	want := maps.Clone(baoAuditTestRoles)
	for _, name := range kindFullOnlyTestRoles {
		delete(want, "bao-"+name)
	}
	var mu sync.Mutex
	seen := make(map[string]int)
	socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Host != "localhost" || r.URL.RawQuery != "" || r.ContentLength != 0 ||
			r.Header.Get("X-Vault-Request") != "true" || r.Header.Get("X-Vault-Token") != "hvb.fixture" || r.Header.Get("Cache-Control") != "no-store" {
			t.Error("unexpected audit request")
		}
		for _, name := range []string{"Authorization", "X-Vault-Namespace", "Cookie"} {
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
		role, ok := want[strings.TrimPrefix(r.URL.Path, baoAuditTestRolePrefix)]
		if !ok || !strings.HasPrefix(r.URL.Path, baoAuditTestRolePrefix) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeBaoAuditTestRole(w, role.data())
	})
	if err := auditBaoTestSocket(t.Context(), socket); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(want)+1 || seen[baoAuditTestKVPath] != 1 {
		t.Fatalf("unexpected audited paths %v", seen)
	}
	for name := range want {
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
			err := auditBaoTestSocket(t.Context(), socket)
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
		{"malformed", 200, `{"data":"private-response"}`, "invalid audit response"},
		{"trailing JSON", 200, `{"data":{"cas_required":true}}{}`, "invalid audit response"},
		{"duplicate field", 200, `{"data":{"cas_required":false,"cas_required":true}}`, "invalid audit response"},
		{"unexpected auth", 200, `{"data":{"cas_required":true},"auth":{"client_token":"private-response"}}`, "invalid audit response"},
		{"oversize", 200, `{"data":{"cas_required":true}}` + strings.Repeat(" ", baoAuditMaxBodyBytes), "invalid audit response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := baoAuditTestKVPath
			if tc.code == http.StatusNotFound {
				path = baoAuditTestReaderPath
			}
			socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/private-response" {
					t.Error("followed the audit redirect")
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
			err := auditBaoTestSocket(t.Context(), socket)
			if err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(path, "/v1/")) ||
				!strings.Contains(err.Error(), tc.reason) || strings.Contains(err.Error(), "private-response") {
				t.Fatalf("unexpected config audit result %v", err)
			}
		})
	}
}

func TestBaoFoundationLimitsRequestsDuringStartup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		failAt int32
		status int
		want   string
	}{
		{"unavailable upstream", 1, 500, "HTTP 500"},
		{"login pending", 1, 403, "HTTP 403"},
		{"CAS disabled", 1, 200, "cas_required"},
		{"mid-audit", 3, 500, "HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			var failed atomic.Bool
			socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				i := reads.Add(1)
				if i == 1 && r.URL.Path != baoAuditTestKVPath {
					t.Error("audit did not start with the KV config")
				}
				if i != tc.failAt || failed.Swap(true) {
					serveCorrectBaoAuditTestData(w, r)
					return
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, `{"data":{"cas_required":false}}`)
			})
			writer := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("no role writer request is allowed during startup failure")
				w.WriteHeader(http.StatusForbidden)
			})
			auditClient, writerClient := newAuditAgentClient(socket), newAuditAgentClient(writer)
			defer auditClient.CloseIdleConnections()
			defer writerClient.CloseIdleConnections()
			if err := auditBaoFoundation(t.Context(), testAuditSession(auditClient), testAgentRoleWriter(writerClient), unifiedKindPKIProfile); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			if n := reads.Load(); n != tc.failAt {
				t.Fatalf("attempt sent %d requests, want %d", n, tc.failAt)
			}
			reads.Store(0)
			if err := auditBaoFoundation(t.Context(), testAuditSession(auditClient), testAgentRoleWriter(writerClient), unifiedKindPKIProfile); err != nil {
				t.Fatalf("healthy retry must complete the whole audit: %v", err)
			}
			if seen, want := int(reads.Load()), 1+len(baoFoundationAuditRoles(unifiedKindPKIProfile, false)); seen != want {
				t.Fatalf("healthy retry sent %d reads, want %d", seen, want)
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
	if err := auditBaoTestSocket(ctx, socket); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

type baoAuditTestRole struct {
	name, account, namespace, audience string
	ttl                                int
}

var baoAuditTestRoles = map[string]baoAuditTestRole{
	"bao-d5-reference-server":     {"bao-d5-reference-server", "bao-d5-reference-server", "prt-iori", "vault://prt-iori/bao-d5-reference-server", 60},
	"bao-d5-reference-api-client": {"bao-d5-reference-api-client", "bao-d5-reference-api-client", "prt-iori", "vault://prt-iori/bao-d5-reference-api-client", 60},
	"bao-d5-lease-server":         {"bao-d5-lease-server", "bao-d5-lease-server", "prt-iori", "vault://prt-iori/bao-d5-lease-server", 60},
	"bao-d5-lease-client":         {"bao-d5-lease-client", "bao-d5-lease-client", "prt-iori", "vault://prt-iori/bao-d5-lease-client", 60},

	"bao-iori-proxy-to-database-metadata-client":      {"bao-iori-proxy-to-database-metadata-client", "bao-iori-proxy-to-database-metadata-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-database-metadata-client", 60},
	"bao-iori-proxy-to-database-target-client":        {"bao-iori-proxy-to-database-target-client", "bao-iori-proxy-to-database-target-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-database-target-client", 60},
	"bao-iori-proxy-to-kaname-registration-client":    {"bao-iori-proxy-to-kaname-registration-client", "bao-iori-proxy-to-kaname-registration-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-kaname-registration-client", 60},
	"bao-iori-controller-database-provider-server":    {"bao-iori-controller-database-provider-server", "bao-iori-controller-database-provider-server", "prt-iori", "vault://prt-iori/bao-iori-controller-database-provider-server", 60},
	"bao-iori-proxy-to-database-binding-lease-client": {"bao-iori-proxy-to-database-binding-lease-client", "bao-iori-proxy-to-database-binding-lease-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-database-binding-lease-client", 60},
	"bao-iori-proxy-to-database-data-lease-client":    {"bao-iori-proxy-to-database-data-lease-client", "bao-iori-proxy-to-database-data-lease-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-database-data-lease-client", 60},

	"bao-d5-reference-wal":                         {"bao-d5-reference-wal", "bao-d5-reference-wal", "prt-iori", "vault://prt-iori/bao-d5-reference-wal", 60},
	"bao-d5-signer-wal":                            {"bao-d5-signer-wal", "bao-d5-signer-wal", "prt-iori", "vault://prt-iori/bao-d5-signer-wal", 60},
	"bao-d5-manager-wal":                           {"bao-d5-manager-wal", "bao-d5-manager-wal", "prt-iori", "vault://prt-iori/bao-d5-manager-wal", 60},
	"bao-d5-reference-kaname":                      {"bao-d5-reference-kaname", "bao-d5-reference-kaname", "prt-iori", "vault://prt-iori/bao-d5-reference-kaname", 60},
	"bao-d5-mount-read":                            {"bao-d5-mount-read", "bao-d5-mount-read", "prt-iori", "vault://prt-iori/bao-d5-mount-read", 60},
	"iori-reader":                                  {"iori-reader", "iori-api", "prt-iori", "iori://kind/iori-reader", 300},
	"openbao-platform-key-writer":                  {"openbao-platform-key-writer", "openbao-platform-controller", "prt-openbao", "iori://kind/openbao-platform-key-writer", 300},
	"kaname-signing":                               {"kaname-signing", "kaname", "prt-kaname", "iori://kind/kaname-signing", 300},
	"envoy-reader":                                 {"envoy-reader", "envoy-gateway", "prt-envoy", "iori://kind/envoy-reader", 300},
	"iori-proxy-reader":                            {"iori-proxy-reader", "iori-proxy", "prt-iori", "iori://kind/iori-proxy-reader", 300},
	"openbao-platform-oauth":                       {"openbao-platform-oauth", "openbao-platform-controller", "prt-openbao", "iori://kind/openbao-platform-oauth", 300},
	"openbao-platform-authorization":               {"openbao-platform-authorization", "openbao-platform-controller", "prt-openbao", "iori://kind/openbao-platform-authorization", 300},
	"bao-cnpg-webhook":                             {"bao-cnpg-webhook", "bao-cnpg-webhook", "prt-cnpg", "vault://prt-cnpg/bao-cnpg-webhook", 60},
	"bao-kyverno-admission":                        {"bao-kyverno-admission", "bao-kyverno-admission", "prt-kyverno", "vault://prt-kyverno/bao-kyverno-admission", 60},
	"bao-kyverno-cleanup":                          {"bao-kyverno-cleanup", "bao-kyverno-cleanup", "prt-kyverno", "vault://prt-kyverno/bao-kyverno-cleanup", 60},
	"bao-iori-observability-query-server":          {"bao-iori-observability-query-server", "bao-iori-observability-query-server", "prt-observability", "vault://prt-observability/bao-iori-observability-query-server", 60},
	"bao-victoria-webhook":                         {"bao-victoria-webhook", "bao-victoria-webhook", "prt-observability", "vault://prt-observability/bao-victoria-webhook", 60},
	"bao-kaname-server":                            {"bao-kaname-server", "bao-kaname-server", "prt-kaname", "vault://prt-kaname/bao-kaname-server", 60},
	"bao-kaname-internal":                          {"bao-kaname-internal", "bao-kaname-internal", "prt-openbao", "vault://prt-openbao/bao-kaname-internal", 60},
	"bao-managed-https-issuer-client":              {"bao-managed-https-issuer-client", "bao-managed-https-issuer-client", "prt-openbao", "vault://prt-openbao/bao-managed-https-issuer-client", 60},
	"bao-openbao-server":                           {"bao-openbao-server", "bao-openbao-server", "prt-openbao", "vault://prt-openbao/bao-openbao-server", 60},
	"bao-kaname-bootstrap-signer":                  {"bao-kaname-bootstrap-signer", "bao-kaname-bootstrap-signer", "prt-kaname", "vault://prt-kaname/bao-kaname-bootstrap-signer", 60},
	"bao-kaname-environment-withdrawal-receipt":    {"bao-kaname-environment-withdrawal-receipt", "bao-kaname-environment-withdrawal-receipt", "prt-kaname", "vault://prt-kaname/bao-kaname-environment-withdrawal-receipt", 60},
	"bao-kaname-client":                            {"bao-kaname-client", "bao-kaname-client", "prt-kaname", "vault://prt-kaname/bao-kaname-client", 60},
	"bao-kaname-mailbox":                           {"bao-kaname-mailbox", "bao-kaname-mailbox", "prt-kaname", "vault://prt-kaname/bao-kaname-mailbox", 60},
	"bao-kaname-registration-reader":               {"bao-kaname-registration-reader", "bao-kaname-registration-reader", "prt-iori", "vault://prt-iori/bao-kaname-registration-reader", 60},
	"bao-iori-api-to-kaname-client":                {"bao-iori-api-to-kaname-client", "bao-iori-api-to-kaname-client", "prt-iori", "vault://prt-iori/bao-iori-api-to-kaname-client", 60},
	"bao-iori-proxy-to-kaname-client":              {"bao-iori-proxy-to-kaname-client", "bao-iori-proxy-to-kaname-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-kaname-client", 60},
	"bao-iori-gateway-to-kaname-client":            {"bao-iori-gateway-to-kaname-client", "bao-iori-gateway-to-kaname-client", "prt-iori", "vault://prt-iori/bao-iori-gateway-to-kaname-client", 60},
	"bao-iori-gateway-to-kaname-login-client":      {"bao-iori-gateway-to-kaname-login-client", "bao-iori-gateway-to-kaname-login-client", "prt-iori", "vault://prt-iori/bao-iori-gateway-to-kaname-login-client", 60},
	"bao-kaname-postgres-server":                   {"bao-kaname-postgres-server", "bao-kaname-postgres-server", "prt-kaname", "vault://prt-kaname/bao-kaname-postgres-server", 60},
	"bao-kaname-postgres-replication":              {"bao-kaname-postgres-replication", "bao-kaname-postgres-replication", "prt-kaname", "vault://prt-kaname/bao-kaname-postgres-replication", 60},
	"bao-kaname-postgres-migrator":                 {"bao-kaname-postgres-migrator", "bao-kaname-postgres-migrator", "prt-kaname", "vault://prt-kaname/bao-kaname-postgres-migrator", 60},
	"bao-kaname-postgres-runtime":                  {"bao-kaname-postgres-runtime", "bao-kaname-postgres-runtime", "prt-kaname", "vault://prt-kaname/bao-kaname-postgres-runtime", 60},
	"bao-kaname-postgres-role-writer":              {"bao-kaname-postgres-role-writer", "bao-kaname-postgres-role-writer", "prt-kaname", "vault://prt-kaname/bao-kaname-postgres-role-writer", 60},
	"bao-iori-postgres-server":                     {"bao-iori-postgres-server", "bao-iori-postgres-server", "prt-iori", "vault://prt-iori/bao-iori-postgres-server", 60},
	"bao-iori-postgres-replication":                {"bao-iori-postgres-replication", "bao-iori-postgres-replication", "prt-iori", "vault://prt-iori/bao-iori-postgres-replication", 60},
	"bao-iori-postgres-migrate":                    {"bao-iori-postgres-migrate", "bao-iori-postgres-migrate", "prt-iori", "vault://prt-iori/bao-iori-postgres-migrate", 60},
	"bao-iori-postgres-api":                        {"bao-iori-postgres-api", "bao-iori-postgres-api", "prt-iori", "vault://prt-iori/bao-iori-postgres-api", 60},
	"bao-iori-proxy-to-postgres-client":            {"bao-iori-proxy-to-postgres-client", "bao-iori-proxy-to-postgres-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-postgres-client", 60},
	"bao-iori-postgres-vault-projection-proof":     {"bao-iori-postgres-vault-projection-proof", "bao-iori-postgres-vault-projection-proof", "prt-iori", "vault://prt-iori/bao-iori-postgres-vault-projection-proof", 60},
	"bao-iori-postgres-vault-projection-reconcile": {"bao-iori-postgres-vault-projection-reconcile", "bao-iori-postgres-vault-projection-reconcile", "prt-iori", "vault://prt-iori/bao-iori-postgres-vault-projection-reconcile", 60},
	"bao-iori-controller-to-postgres-client":       {"bao-iori-controller-to-postgres-client", "bao-iori-controller-to-postgres-client", "prt-iori", "vault://prt-iori/bao-iori-controller-to-postgres-client", 60},
	"bao-iori-postgres-wal-observer":               {"bao-iori-postgres-wal-observer", "bao-iori-postgres-wal-observer", "prt-iori", "vault://prt-iori/bao-iori-postgres-wal-observer", 60},
	"bao-iori-postgres-wal-genesis-consumer":       {"bao-iori-postgres-wal-genesis-consumer", "bao-iori-postgres-wal-genesis-consumer", "prt-iori", "vault://prt-iori/bao-iori-postgres-wal-genesis-consumer", 60},
	"bao-iori-postgres-db-order-installer":         {"bao-iori-postgres-db-order-installer", "bao-iori-postgres-db-order-installer", "prt-iori", "vault://prt-iori/bao-iori-postgres-db-order-installer", 60},
	"bao-iori-postgres-db-order-reader":            {"bao-iori-postgres-db-order-reader", "bao-iori-postgres-db-order-reader", "prt-iori", "vault://prt-iori/bao-iori-postgres-db-order-reader", 60},
	"bao-iori-postgres-db-order-lease":             {"bao-iori-postgres-db-order-lease", "bao-iori-postgres-db-order-lease", "prt-iori", "vault://prt-iori/bao-iori-postgres-db-order-lease", 60},
	"bao-iori-postgres-db-order-lease-manager":     {"bao-iori-postgres-db-order-lease-manager", "bao-iori-postgres-db-order-lease-manager", "prt-iori", "vault://prt-iori/bao-iori-postgres-db-order-lease-manager", 60},
	"bao-zot-server":                               {"bao-zot-server", "bao-zot-server", "prt-zot", "vault://prt-zot/bao-zot-server", 60},
	"bao-launch-publisher":                         {"bao-launch-publisher", "bao-launch-publisher", "prt-oci-publish", "vault://prt-oci-publish/bao-launch-publisher", 60},
	"bao-application-publisher":                    {"bao-application-publisher", "bao-application-publisher", "prt-oci-publish", "vault://prt-oci-publish/bao-application-publisher", 60},
	"bao-application-publisher-client":             {"bao-application-publisher-client", "bao-application-publisher-client", "prt-oci-publish", "vault://prt-oci-publish/bao-application-publisher-client", 60},
	"bao-envoy-gateway":                            {"bao-envoy-gateway", "bao-envoy-gateway", "prt-envoy", "vault://prt-envoy/bao-envoy-gateway", 60},
	"bao-envoy":                                    {"bao-envoy", "bao-envoy", "prt-envoy", "vault://prt-envoy/bao-envoy", 60},
	"bao-envoy-rate-limit":                         {"bao-envoy-rate-limit", "bao-envoy-rate-limit", "prt-envoy", "vault://prt-envoy/bao-envoy-rate-limit", 60},
	"bao-public-gateway":                           {"bao-public-gateway", "bao-public-gateway", "prt-envoy", "vault://prt-envoy/bao-public-gateway", 60},
	"bao-api-route-proof":                          {"bao-api-route-proof", "bao-api-route-proof", "prt-iori", "vault://prt-iori/bao-api-route-proof", 60},
	"bao-iori-environment-withdrawal-permit":       {"bao-iori-environment-withdrawal-permit", "bao-iori-environment-withdrawal-permit", "prt-iori", "vault://prt-iori/bao-iori-environment-withdrawal-permit", 60},
	"bao-vault-projection-proof-signing":           {"bao-vault-projection-proof-signing", "bao-vault-projection-proof-signing", "prt-iori", "vault://prt-iori/bao-vault-projection-proof-signing", 60},
	"bao-delivery-proof":                           {"bao-delivery-proof", "bao-delivery-proof", "prt-iori", "vault://prt-iori/bao-delivery-proof", 60},
	"bao-workload-owner":                           {"bao-workload-owner", "bao-workload-owner", "prt-iori", "vault://prt-iori/bao-workload-owner", 60},
	"bao-iori-projection-proof-metadata":           {"bao-iori-projection-proof-metadata", "bao-iori-projection-proof-metadata", "prt-iori", "vault://prt-iori/bao-iori-projection-proof-metadata", 60},
	"bao-iori-projection-proof-profile":            {"bao-iori-projection-proof-profile", "bao-iori-projection-proof-profile", "prt-iori", "vault://prt-iori/bao-iori-projection-proof-profile", 60},
	"bao-iori-projection-reconcile-metadata":       {"bao-iori-projection-reconcile-metadata", "bao-iori-projection-reconcile-metadata", "prt-iori", "vault://prt-iori/bao-iori-projection-reconcile-metadata", 60},
	"bao-iori-projection-reconcile-profile":        {"bao-iori-projection-reconcile-profile", "bao-iori-projection-reconcile-profile", "prt-iori", "vault://prt-iori/bao-iori-projection-reconcile-profile", 60},
	"bao-iori-oauth-mint":                          {"bao-iori-oauth-mint", "bao-iori-oauth-mint", "prt-openbao", "vault://prt-openbao/bao-iori-oauth-mint", 60},
	"bao-iori-api-server":                          {"bao-iori-api-server", "bao-iori-api-server", "prt-iori", "vault://prt-iori/bao-iori-api-server", 60},
	"bao-iori-gateway-server":                      {"bao-iori-gateway-server", "bao-iori-gateway-server", "prt-iori", "vault://prt-iori/bao-iori-gateway-server", 60},
	"bao-iori-proxy-server":                        {"bao-iori-proxy-server", "bao-iori-proxy-server", "prt-iori", "vault://prt-iori/bao-iori-proxy-server", 60},
	"bao-native-admission":                         {"bao-native-admission", "bao-native-admission", "prt-iori", "vault://prt-iori/bao-native-admission", 60},
	"bao-iori-api-to-proxy-client":                 {"bao-iori-api-to-proxy-client", "bao-iori-api-to-proxy-client", "prt-iori", "vault://prt-iori/bao-iori-api-to-proxy-client", 60},
	"bao-controller":                               {"bao-controller", "bao-controller", "prt-iori", "vault://prt-iori/bao-controller", 60},
	"bao-controller-owner-control":                 {"bao-controller-owner-control", "bao-controller-owner-control", "prt-iori", "vault://prt-iori/bao-controller-owner-control", 60},
	"bao-controller-plan-owner":                    {"bao-controller-plan-owner", "bao-controller-plan-owner", "prt-iori", "vault://prt-iori/bao-controller-plan-owner", 60},
	"bao-iori-controller-to-proxy-client":          {"bao-iori-controller-to-proxy-client", "bao-iori-controller-to-proxy-client", "prt-iori", "vault://prt-iori/bao-iori-controller-to-proxy-client", 60},
	"bao-iori-proxy-internal-client":               {"bao-iori-proxy-internal-client", "bao-iori-proxy-internal-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-internal-client", 60},
	"bao-iori-proxy-to-api-client":                 {"bao-iori-proxy-to-api-client", "bao-iori-proxy-to-api-client", "prt-iori", "vault://prt-iori/bao-iori-proxy-to-api-client", 60},
	"bao-iori-acl-controller-to-api-client":        {"bao-iori-acl-controller-to-api-client", "bao-iori-acl-controller-to-api-client", "prt-iori", "vault://prt-iori/bao-iori-acl-controller-to-api-client", 60},
	"bao-iori-acl-controller-to-proxy-client":      {"bao-iori-acl-controller-to-proxy-client", "bao-iori-acl-controller-to-proxy-client", "prt-iori", "vault://prt-iori/bao-iori-acl-controller-to-proxy-client", 60},

	"bao-openbao-platform-to-kaname-postgres-client": {"bao-openbao-platform-to-kaname-postgres-client", "bao-openbao-platform-to-kaname-postgres-client", "prt-openbao", "vault://prt-openbao/bao-openbao-platform-to-kaname-postgres-client", 60},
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

func testAuditSession(client *http.Client) platformKubernetesSession {
	return platformKubernetesSession{bao: baoClient{origin: "http://localhost", http: client}, token: "hvb.fixture", until: time.Now().Add(time.Minute)}
}

func newAuditAgentClient(socket string) *http.Client {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &http.Client{
		Timeout:   apiTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
