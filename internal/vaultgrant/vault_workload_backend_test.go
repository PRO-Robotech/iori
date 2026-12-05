// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const workloadTestMaxTTL = 2 * time.Minute

func TestVaultWorkloadBackendTLS(t *testing.T) {
	for _, test := range []struct {
		name        string
		field       string
		value       any
		policy      func(VaultWorkloadScope) string
		status      int
		wantErr     error
		wantOK      bool
		wantRole    bool
		noPaths     bool
		mount       string
		pinned      string
		recheck     bool
		mountMode   string
		mountPlugin string
	}{
		{name: "exact HCL set", wantOK: true, wantRole: true},
		{name: "matching pinned policy", pinned: "workload-acl", wantOK: true, wantRole: true},
		{name: "different pinned policy", pinned: "other", wantErr: ErrVaultRoleDrift},
		{name: "other plugin", mount: "jwt", wantErr: ErrVaultRoleDrift},
		{name: "auth mount forces batch tokens", mountMode: "batch", wantRole: true, wantErr: ErrVaultRoleDrift},
		{name: "auth mount defaults to batch tokens", mountMode: "default-batch", wantRole: true, wantOK: true},
		{name: "unrecognized auth mount token type", mountMode: "custom", wantRole: true, wantErr: vaultkv.ErrUnavailable},
		{name: "mount metadata reports another plugin", mountPlugin: "jwt", wantRole: true, wantErr: ErrVaultRoleDrift},
		{name: "role audience changed during ACL read", field: "audience", value: "urn:iori:other", recheck: true, wantRole: true, wantErr: ErrVaultRoleDrift},
		{name: "role policy remapped during ACL read", field: "token_policies", value: []string{"different-acl"}, recheck: true, wantRole: true, wantErr: ErrVaultRoleDrift},
		{name: "exact JSON set", policy: func(s VaultWorkloadScope) string {
			return fmt.Sprintf(`{"path":{%q:{"capabilities":["read"]},%q:{"capabilities":["read"]}}}`, s.DataPaths[0], s.DataPaths[1])
		}, wantOK: true, wantRole: true},
		{name: "foreign service account", field: "bound_service_account_names", value: []string{"neighbor"}, wantErr: ErrVaultRoleDrift},
		{name: "wildcard service account", field: "bound_service_account_names", value: []string{"*"}, wantErr: ErrVaultRoleDrift},
		{name: "wildcard namespace", field: "bound_service_account_namespaces", value: []string{"*"}, wantErr: ErrVaultRoleDrift},
		{name: "namespace selector", field: "bound_service_account_namespace_selector", value: "matchLabels: {shared: enabled}", wantErr: ErrVaultRoleDrift},
		{name: "different audience", field: "audience", value: "urn:iori:profile:prod", wantErr: ErrVaultRoleDrift},
		{name: "unconstrained audience", field: "audience", wantErr: ErrVaultRoleDrift},
		{name: "default policy enabled", field: "token_no_default_policy", value: false, wantErr: ErrVaultRoleDrift},
		{name: "extra attached policy", field: "token_policies", value: []string{"workload-acl", "other"}, wantErr: ErrVaultRoleDrift},
		{name: "root policy", field: "token_policies", value: []string{"root"}, wantErr: ErrVaultRoleDrift},
		{name: "reserved default policy", field: "token_policies", value: []string{"default"}, wantErr: ErrVaultRoleDrift},
		{name: "deprecated policy disagrees", field: "policies", value: []string{"other"}, wantErr: ErrVaultRoleDrift},
		{name: "alias by name", field: "alias_name_source", value: "serviceaccount_name", wantErr: ErrVaultRoleDrift},
		{name: "custom alias metadata", field: "alias_metadata", value: map[string]string{"custom": "value"}, wantErr: ErrVaultRoleDrift},
		{name: "invalid native field type", field: "bound_service_account_namespaces", value: "account-1", wantErr: vaultkv.ErrUnavailable},
		{name: "unknown native field", field: "additional_policies", value: []string{"other"}, wantErr: vaultkv.ErrUnavailable},
		{name: "periodic service token", field: "token_period", value: 30, wantErr: ErrVaultRoleDrift},
		{name: "uncapped token", field: "token_explicit_max_ttl", value: 0, wantErr: ErrVaultRoleDrift},
		{name: "hard cap exceeds installation", field: "token_explicit_max_ttl", value: 121, wantErr: ErrVaultRoleDrift},
		{name: "TTL defaults to auth mount", field: "token_ttl", value: 0, wantErr: ErrVaultRoleDrift},
		{name: "initial TTL exceeds hard cap", field: "token_ttl", value: 100, wantErr: ErrVaultRoleDrift},
		{name: "negative initial TTL", field: "token_ttl", value: -1, wantErr: ErrVaultRoleDrift},
		{name: "optional maximum below initial TTL", field: "token_max_ttl", value: 29, wantErr: ErrVaultRoleDrift},
		{name: "optional maximum within installation", field: "token_max_ttl", value: 30, wantRole: true, wantOK: true},
		{name: "optional maximum exceeds installation", field: "token_max_ttl", value: 121, wantErr: ErrVaultRoleDrift},
		{name: "batch token", field: "token_type", value: "batch", wantErr: ErrVaultRoleDrift},
		{name: "mount default token type", field: "token_type", value: "default", wantErr: ErrVaultRoleDrift},
		{name: "non explicit service token", field: "token_type", value: "default-service", wantErr: ErrVaultRoleDrift},
		{name: "legacy TTL agrees", field: "ttl", value: 30, wantRole: true, wantOK: true},
		{name: "legacy TTL contradicts", field: "ttl", value: 40, wantErr: ErrVaultRoleDrift},
		{name: "legacy period contradicts", field: "period", value: 10, wantErr: ErrVaultRoleDrift},
		{name: "legacy use count contradicts", field: "num_uses", value: 10, wantErr: ErrVaultRoleDrift},
		{name: "malformed duration string", field: "token_ttl", value: "30", wantErr: vaultkv.ErrUnavailable},
		{name: "malformed fractional seconds", field: "token_ttl", value: json.Number("30.000000000000001"), wantErr: vaultkv.ErrUnavailable},
		{name: "omitted period", field: "token_period", wantErr: vaultkv.ErrUnavailable},
		{name: "forbidden", status: http.StatusForbidden, wantErr: vaultkv.ErrUnavailable},
		{name: "redirect", status: http.StatusTemporaryRedirect, wantErr: vaultkv.ErrUnavailable},
		{name: "native absence", status: http.StatusNotFound},
		{name: "no paths or token policies", noPaths: true, field: "token_policies", value: []string{}, wantOK: true},
		{name: "no paths and empty ACL", noPaths: true, policy: func(VaultWorkloadScope) string { return "# No permissions\n" }, wantRole: true, wantOK: true},
		{name: "no paths and retained permissions", noPaths: true, policy: func(VaultWorkloadScope) string { return workloadACL("secrets/data/other") }, wantRole: true, wantErr: ErrVaultRoleDrift},
		{name: "missing path", policy: func(s VaultWorkloadScope) string { return workloadACL(s.DataPaths[0]) }, wantErr: ErrVaultRoleDrift, wantRole: true},
		{name: "extra path", policy: func(s VaultWorkloadScope) string {
			return workloadACL(s.DataPaths[0], s.DataPaths[1], "secrets/data/other")
		}, wantErr: ErrVaultRoleDrift, wantRole: true},
		{name: "duplicate path", policy: func(s VaultWorkloadScope) string { return workloadACL(s.DataPaths[0], s.DataPaths[1], s.DataPaths[1]) }, wantErr: ErrVaultRoleDrift, wantRole: true},
		{name: "extra capability", policy: func(s VaultWorkloadScope) string {
			return workloadACL(s.DataPaths[0]) + fmt.Sprintf(`path %q { capabilities = ["read", "update"] }`, s.DataPaths[1])
		}, wantErr: ErrVaultRoleDrift, wantRole: true},
		{name: "wildcard path", policy: func(s VaultWorkloadScope) string { return workloadACL(s.DataPaths[0], "database/creds/data/*") }, wantErr: ErrVaultRoleDrift, wantRole: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			scope := workloadTestScope()
			scope.Policy = test.pinned
			policy := workloadACL(scope.DataPaths[1], scope.DataPaths[0])
			if test.noPaths {
				scope.DataPaths = nil
			}
			if test.policy != nil {
				policy = test.policy(scope)
			}
			mount := "kubernetes"
			if test.mount != "" {
				mount = test.mount
			}
			role := workloadTestRole(scope)
			if test.field != "" && !test.recheck {
				setWorkloadRoleField(role, test.field, test.value)
			}
			firstRole := nativeVaultTestJSON(t, map[string]any{"mount_type": mount, "data": role})
			secondRole := firstRole
			if test.recheck {
				setWorkloadRoleField(role, test.field, test.value)
				secondRole = nativeVaultTestJSON(t, map[string]any{"mount_type": mount, "data": role})
			}
			rolePath := "/v1/auth/iori/kubernetes/role/" + scope.Role
			policyPath := "/v1/sys/policies/acl/workload-acl"
			mountPath := "/v1/sys/mounts/auth/iori/kubernetes"
			mountMode := test.mountMode
			if mountMode == "" {
				mountMode = "default-service"
			}
			mountPlugin := test.mountPlugin
			if mountPlugin == "" {
				mountPlugin = "kubernetes"
			}
			mountBody := nativeVaultTestJSON(t, map[string]any{"data": map[string]any{
				"type": mountPlugin, "config": map[string]any{"token_type": mountMode},
			}})
			requests := make(chan string, 4)
			var policyServed atomic.Bool
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("X-Vault-Token") != nativeRoleToken ||
					r.Header.Get("X-Vault-Namespace") != nativeRoleNamespace || r.URL.RawQuery != "" || r.ContentLength != 0 {
					t.Errorf("unexpected metadata request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				requests <- r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case rolePath:
					if test.status != 0 {
						w.Header().Set("Location", policyPath)
						w.WriteHeader(test.status)
						_, _ = w.Write([]byte(`{"errors":[]}`))
						return
					}
					raw := firstRole
					if policyServed.Load() {
						raw = secondRole
					}
					_, _ = w.Write([]byte(raw))
				case policyPath:
					policyServed.Store(true)
					_, _ = w.Write([]byte(nativeVaultTestJSON(t, map[string]any{"data": map[string]any{"name": "workload-acl", "policy": policy}})))
				case mountPath:
					_, _ = w.Write([]byte(mountBody))
				default:
					t.Errorf("unexpected metadata endpoint %q", r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			backend, err := NewVaultWorkloadBackend(VaultWorkloadBackendConfig{
				Origin: server.URL, Namespace: nativeRoleNamespace, KubernetesMount: "iori/kubernetes",
				KVMounts: []string{"secrets", "database/creds"}, Token: nativeRoleToken, Roots: roots, MaxTokenTTL: workloadTestMaxTTL,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(backend.Close)
			ok, err := backend.VerifyWorkloadRole(t.Context(), scope)
			if ok != test.wantOK || !errors.Is(err, test.wantErr) {
				t.Fatalf("VerifyWorkloadRole = %t, %v, want %t, %v", ok, err, test.wantOK, test.wantErr)
			}
			wantRequests := []string{rolePath}
			if test.wantRole {
				wantRequests = append(wantRequests, policyPath)
			}
			if test.wantOK || test.recheck || test.mountMode != "" || test.mountPlugin != "" {
				wantRequests = append(wantRequests, mountPath)
			}
			if test.wantOK || test.recheck {
				wantRequests = append(wantRequests, rolePath)
			}
			close(requests)
			var gotRequests []string
			for request := range requests {
				gotRequests = append(gotRequests, request)
			}
			if !reflect.DeepEqual(gotRequests, wantRequests) {
				t.Fatalf("metadata requests = %v, want %v", gotRequests, wantRequests)
			}
		})
	}
}

func setWorkloadRoleField(role map[string]any, name string, value any) {
	if value == nil {
		delete(role, name)
		return
	}
	role[name] = value
}

func TestVaultWorkloadScopeRejectsUnsafePaths(t *testing.T) {
	backend, err := NewVaultWorkloadBackend(VaultWorkloadBackendConfig{
		Origin: "https://vault.invalid", KubernetesMount: "workloads", KVMounts: []string{"secrets"},
		Token: nativeRoleToken, Roots: x509.NewCertPool(), MaxTokenTTL: workloadTestMaxTTL,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.Close)
	for _, path := range []string{
		"secrets/data/", "secrets/data/neighbor/*", "secrets/data/+", "secrets/data/../metadata", "secrets/data/%2f",
		"secrets/data/path?version=2", "secrets/data/path//extra", "/secrets/data/object", "other/data/object",
		"secrets/metadata/object", "secrets/subkeys/object", "sys/data/acl", "secrets2/data/record",
	} {
		t.Run(path, func(t *testing.T) {
			scope := workloadTestScope()
			scope.DataPaths = []string{path}
			if ok, err := backend.VerifyWorkloadRole(t.Context(), scope); ok || !errors.Is(err, ErrScope) {
				t.Fatalf("invalid scope = %t, %v", ok, err)
			}
		})
	}
}

func TestVaultWorkloadBackendRequiresConfiguredTTL(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second, 500 * time.Millisecond, 1500 * time.Millisecond} {
		if backend, err := NewVaultWorkloadBackend(VaultWorkloadBackendConfig{
			Origin: "https://vault.invalid", KubernetesMount: "workloads", KVMounts: []string{"secrets"},
			Token: nativeRoleToken, Roots: x509.NewCertPool(), MaxTokenTTL: ttl,
		}); err == nil || backend != nil {
			t.Errorf("invalid bound %v was accepted", ttl)
		}
	}
}

func TestVaultWorkloadBackendNativeVault(t *testing.T) {
	binary := os.Getenv("IORI_VAULT_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_VAULT_NATIVE_BINARY to run against isolated Vault Community 1.21.4")
	}
	fixture := startNativeRoleVault(t, binary)
	scope := workloadTestScope()
	const mount = "fixture/cluster-kubernetes"
	const policy = "workload-acl"
	rolePath, policyPath := "auth/"+mount+"/role/"+scope.Role, "sys/policies/acl/"+policy
	mountPath := "sys/mounts/auth/" + mount
	fixture.admin(http.MethodPost, "sys/auth/"+mount, map[string]string{"type": "kubernetes"})
	for _, kv := range []string{"secrets", "database/creds"} {
		fixture.admin(http.MethodPost, "sys/mounts/"+kv, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	}
	fixture.admin(http.MethodPost, scope.DataPaths[0], map[string]any{"data": map[string]string{"fixture": "synthetic"}})
	reader := fixture.credential("workload-metadata-reader", workloadACL(rolePath, policyPath, mountPath))
	backend, err := NewVaultWorkloadBackend(VaultWorkloadBackendConfig{
		Origin: fixture.origin, KubernetesMount: mount, KVMounts: []string{"secrets", "database/creds"},
		Token: reader, Roots: fixture.roots, MaxTokenTTL: workloadTestMaxTTL,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.Close)
	assert := func(wantOK bool, wantErr error) {
		t.Helper()
		if ok, err := backend.VerifyWorkloadRole(t.Context(), scope); ok != wantOK || !errors.Is(err, wantErr) {
			t.Fatalf("native verification = %t, %v, want %t, %v", ok, err, wantOK, wantErr)
		}
	}
	assert(false, nil)
	role := map[string]any{
		"bound_service_account_names": []string{scope.ApplicationID}, "bound_service_account_namespaces": []string{scope.AccountID},
		"audience": scope.Audience, "alias_name_source": "serviceaccount_uid",
		"token_policies": []string{policy}, "token_no_default_policy": true,
		"token_type": "service", "token_ttl": 30, "token_explicit_max_ttl": 90,
	}
	fixture.admin(http.MethodPost, rolePath, role)
	assert(false, nil)
	fixture.admin(http.MethodPost, policyPath, map[string]string{"policy": workloadACL(scope.DataPaths[0], scope.DataPaths[1])})
	assert(true, nil)
	fixture.admin(http.MethodPost, "sys/auth/"+mount+"/tune", map[string]string{"token_type": "default-batch"})
	assert(true, nil)
	fixture.admin(http.MethodPost, "sys/auth/"+mount+"/tune", map[string]string{"token_type": "batch"})
	assert(false, ErrVaultRoleDrift)
	fixture.admin(http.MethodPost, "sys/auth/"+mount+"/tune", map[string]string{"token_type": "service"})
	assert(true, nil)
	role["token_period"] = 15
	fixture.admin(http.MethodPost, rolePath, role)
	assert(false, ErrVaultRoleDrift)
	role["token_period"] = 0
	fixture.admin(http.MethodPost, rolePath, role)
	assert(true, nil)
	for _, req := range []struct{ method, path string }{
		{http.MethodGet, scope.DataPaths[0]}, {http.MethodGet, "sys/auth"}, {http.MethodGet, "identity/entity/id/test"},
		{http.MethodGet, "auth/" + mount + "/config"}, {http.MethodGet, "sys/auth/" + mount + "/tune"},
		{http.MethodPost, rolePath}, {http.MethodPost, policyPath}, {http.MethodPost, "sys/auth/" + mount + "/tune"},
	} {
		if status, _ := fixture.call(req.method, req.path, reader, nil); status != http.StatusForbidden {
			t.Errorf("metadata credential request %s %s: HTTP %d, want 403", req.method, req.path, status)
		}
	}
	fixture.admin(http.MethodPost, policyPath, map[string]string{"policy": workloadACL(scope.DataPaths[0], scope.DataPaths[1], "database/creds/data/extra")})
	assert(false, ErrVaultRoleDrift)
	role["token_policies"] = []string{}
	fixture.admin(http.MethodPost, rolePath, role)
	assert(false, ErrVaultRoleDrift)
	scope.DataPaths = nil
	assert(true, nil)
}

func workloadTestScope() VaultWorkloadScope {
	return VaultWorkloadScope{
		AccountID: "account-1", ApplicationID: "application-1", Role: "workload-role", Audience: "urn:iori:profile:staging",
		DataPaths: []string{"secrets/data/account-1/environment-1/secret/1", "database/creds/data/account-1/environment-1/connection", "secrets/data/account-1/environment-1/secret/1"},
	}
}

func workloadTestRole(scope VaultWorkloadScope) map[string]any {
	return map[string]any{
		"bound_service_account_names": []string{scope.ApplicationID}, "bound_service_account_namespaces": []string{scope.AccountID},
		"bound_service_account_namespace_selector": "", "audience": scope.Audience, "alias_name_source": "serviceaccount_uid",
		"token_policies": []string{"workload-acl"}, "token_no_default_policy": true, "alias_metadata": map[string]string{},
		"token_bound_cidrs": []string{}, "token_explicit_max_ttl": 90, "token_max_ttl": 0, "token_period": 0,
		"token_type": "service", "token_ttl": 30, "token_num_uses": 0,
	}
}

func workloadACL(paths ...string) string {
	var policy string
	for _, path := range paths {
		policy += fmt.Sprintf("# Exact KV data path\npath %q /* literal */ { capabilities = [\"read\",] }\n", path)
	}
	return policy
}
