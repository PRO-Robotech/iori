// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	fixtureEnrollmentRoleToken   = "hvs.role-read-fixture"
	fixtureEnrollmentPolicyToken = "hvs.policy-read-fixture"
)

func TestOpenBaoBindingEnrollmentReadsOnlyExactRoleAndPolicy(t *testing.T) {
	var expected atomic.Pointer[OpenBaoBindingIssuerEnrollment]
	var calls atomic.Int32
	expiry := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		stage := calls.Add(1)
		entry := expected.Load()
		if entry == nil || req.Method != http.MethodGet || req.URL.RawQuery != "" ||
			req.Header.Get("X-Vault-Namespace") != entry.Read.Vault.Namespace || req.Header.Get("X-Vault-No-Request-Forwarding") != "true" ||
			req.Header.Get("Authorization") != "" || req.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("read deviated from native enrollment metadata access")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch stage {
		case 2:
			if req.URL.EscapedPath() != "/v1/"+openBaoBindingRoleReadPath+entry.Role || req.Header.Get("X-Vault-Token") != fixtureEnrollmentRoleToken {
				t.Error("role read escaped its exact native route or token")
			}
			writeOpenBaoEnrollmentFixture(t, w, fixtureMetadataRole(*entry), "token", false)
		case 4:
			if req.URL.EscapedPath() != "/v1/"+openBaoBindingPolicyReadPath+entry.Policy || req.Header.Get("X-Vault-Token") != fixtureEnrollmentPolicyToken {
				t.Error("policy read escaped its exact native route or token")
			}
			policy := fixtureMetadataPolicy(*entry)
			policy["expiration"] = expiry.Format(time.RFC3339Nano)
			writeOpenBaoEnrollmentFixture(t, w, policy, "system", true)
		default:
			t.Errorf("unexpected native call at stage %d", stage)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	cfg := openBaoBindingEnrollmentFixture(server)
	entry := cfg.Enrollments[0]
	expected.Store(&entry)
	credential := cfg.ReadCredential
	cfg.ReadCredential = func(ctx context.Context, got OpenBaoBindingIssuerEnrollment, endpoint string) (OpenBaoBindingEnrollmentCredential, error) {
		stage := calls.Add(1)
		if got != entry || (stage != 1 && stage != 3) {
			t.Fatal("credential source received an unexpected query")
		}
		return credential(ctx, got, endpoint)
	}
	reader, err := NewOpenBaoBindingEnrollmentReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC()
	got, err := reader.ReadRolePolicy(t.Context(), entry)
	if err != nil || calls.Load() != 4 || got.Enrollment != entry || got.ObservedAt.Before(started) || got.ObservedAt.After(time.Now()) ||
		got.PolicyVersion != 3 || !got.PolicyExpiresAt.Equal(expiry) || got.TokenExplicitMaxTTL != 30*time.Second {
		t.Fatalf("unexpected exact readback: %+v, %v, stage %d", got, err, calls.Load())
	}
}

func TestOpenBaoBindingEnrollmentRejectsForeignRoutingAndCredentials(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		if req.URL.Path == "/v1/foreign" {
			t.Error("native read followed a redirection")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.Redirect(w, req, "/v1/foreign", http.StatusTemporaryRedirect)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	for _, tc := range []struct {
		name        string
		changeCfg   func(*OpenBaoBindingEnrollmentReaderConfig)
		changeEntry func(*OpenBaoBindingIssuerEnrollment)
		changeCred  func(*OpenBaoBindingEnrollmentCredential)
		wantCalls   int32
	}{
		{name: "other installation", changeEntry: func(e *OpenBaoBindingIssuerEnrollment) { e.Read.Scope.InstallationID = "other" }},
		{name: "other role", changeEntry: func(e *OpenBaoBindingIssuerEnrollment) { e.Role = "other" }},
		{name: "other policy", changeEntry: func(e *OpenBaoBindingIssuerEnrollment) { e.Policy = "other" }},
		{name: "other namespace", changeEntry: func(e *OpenBaoBindingIssuerEnrollment) { e.Read.Vault.Namespace = "other" }},
		{name: "other version", changeEntry: func(e *OpenBaoBindingIssuerEnrollment) { e.Read.Version = "2" }},
		{name: "credential path mismatch", changeCred: func(c *OpenBaoBindingEnrollmentCredential) { c.Path = "sys/policies/acl/other" }},
		{name: "credential origin mismatch", changeCred: func(c *OpenBaoBindingEnrollmentCredential) { c.Vault.Origin += "/" }},
		{name: "credential namespace mismatch", changeCred: func(c *OpenBaoBindingEnrollmentCredential) { c.Vault.Namespace = "" }},
		{name: "credential expired", changeCred: func(c *OpenBaoBindingEnrollmentCredential) { c.ExpiresAt = time.Unix(0, 0) }},
		{name: "wrong server pin", changeCfg: func(c *OpenBaoBindingEnrollmentReaderConfig) { c.ServerSPKISHA256[0] ^= 1 }},
		{name: "redirect does not authorize", wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			cfg := openBaoBindingEnrollmentFixture(server)
			entry := cfg.Enrollments[0]
			if tc.changeCfg != nil {
				tc.changeCfg(&cfg)
			}
			if tc.changeEntry != nil {
				tc.changeEntry(&entry)
				cfg.ReadCredential = func(context.Context, OpenBaoBindingIssuerEnrollment, string) (OpenBaoBindingEnrollmentCredential, error) {
					t.Fatal("foreign enrollment reached the credential source")
					return OpenBaoBindingEnrollmentCredential{}, ErrUnavailable
				}
			}
			if tc.changeCred != nil {
				credential := cfg.ReadCredential
				cfg.ReadCredential = func(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, endpoint string) (OpenBaoBindingEnrollmentCredential, error) {
					value, err := credential(ctx, entry, endpoint)
					tc.changeCred(&value)
					return value, err
				}
			}
			reader, err := NewOpenBaoBindingEnrollmentReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.ReadRolePolicy(t.Context(), entry)
			if !errors.Is(err, ErrUnavailable) || got != (OpenBaoBindingEnrollmentFacts{}) || requests.Load()-before != tc.wantCalls {
				t.Fatal("untrusted or changed inputs reached the native scope or produced facts")
			}
		})
	}
}

func TestOpenBaoBindingEnrollmentRejectsRoleDrift(t *testing.T) {
	entry := OpenBaoBindingIssuerEnrollment{Role: fixtureBindingIssuerRole, Policy: fixtureBindingIssuerPolicy}
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"allowed policy widened", "allowed_policies", []any{entry.Policy, "other"}},
		{"allow glob", "allowed_policies_glob", []any{"d5-*"}},
		{"entity aliases", "allowed_entity_aliases", []any{"foreign"}},
		{"default not disallowed", "disallowed_policies", []any{}},
		{"default enabled", "token_no_default_policy", false},
		{"renewable", "renewable", true},
		{"parented", "orphan", false},
		{"batch token", "token_type", "batch"},
		{"excessive TTL", "token_explicit_max_ttl", json.Number("31")},
		{"absent cap", "token_explicit_max_ttl", json.Number("0")},
		{"conflicting compatibility TTL", "explicit_max_ttl", json.Number("60")},
		{"unlimited uses", "token_num_uses", json.Number("0")},
		{"periodic", "token_period", json.Number("1")},
		{"different role", "name", "foreign"},
		{"unsupported role feature", "external_policy", "foreign"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fixtureMetadataRole(entry)
			data[tc.field] = tc.value
			if ttl, ok := exactOpenBaoMetadataRole(data, entry); ok || ttl != 0 {
				t.Fatal("changed native role was accepted")
			}
		})
	}
}

func TestOpenBaoBindingEnrollmentRejectsNonliteralOrExtraACLAccess(t *testing.T) {
	const metadataPath = "database/subkeys/account/app/db-deadbeef"
	hcl := fmt.Sprintf("path %q { capabilities = [\"read\"] }", metadataPath)
	jsonACL := fmt.Sprintf(`{"path":{%q:{"capabilities":["read"]}}}`, metadataPath)
	for _, tc := range []struct {
		name, document string
		valid          bool
	}{
		{"exact HCL", hcl, true},
		{"exact JSON", jsonACL, true},
		{"different path", strings.Replace(hcl, "/subkeys/", "/data/", 1), false},
		{"wildcard", strings.Replace(hcl, "db-deadbeef", "*", 1), false},
		{"template", strings.Replace(hcl, "db-deadbeef", "{{identity.entity.name}}", 1), false},
		{"extra capability", strings.Replace(hcl, `"read"`, `"read","create"`, 1), false},
		{"extra path", hcl + ` path "sys/policy/*" { capabilities = ["update"] }`, false},
		{"repeated HCL path", hcl + "\n" + hcl, false},
		{"duplicate JSON capabilities", strings.Replace(jsonACL, `"capabilities":["read"]`, `"capabilities":["read"],"capabilities":["read"]`, 1), false},
		{"JSON parameter constraint", strings.Replace(jsonACL, `"capabilities":["read"]`, `"capabilities":["read"],"allowed_parameters":{}`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if exactOpenBaoMetadataACL(tc.document, metadataPath) != tc.valid {
				t.Fatal("wrong literal ACL decision")
			}
		})
	}
}

func TestOpenBaoBindingEnrollmentRejectsUnstableOrAmbiguousNativeReplies(t *testing.T) {
	var expected atomic.Pointer[OpenBaoBindingIssuerEnrollment]
	var mode atomic.Int32
	var policyCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		entry := *expected.Load()
		if req.URL.Path == "/v1/"+openBaoBindingRoleReadPath+entry.Role {
			writeOpenBaoEnrollmentFixture(t, w, fixtureMetadataRole(entry), "token", false)
			return
		}
		policyCalls.Add(1)
		policy := fixtureMetadataPolicy(entry)
		switch mode.Load() {
		case 0:
			t.Error("unpartitioned reader token reached the second request")
		case 1:
			policy["expiration"] = time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
		case 2:
			policy["allow_wildcards_in_identity_templates"] = true
		case 3:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"request_id":"f00341c1-fad5-f6e6-13fd-235617f858a1","lease_id":"","lease_duration":0,"renewable":false,"data":{},"data":{}}`))
			return
		case 4:
			policy["name"] = "wrong-policy"
		}
		writeOpenBaoEnrollmentFixture(t, w, policy, "system", true)
	}))
	defer server.Close()
	for scenario := int32(0); scenario < 5; scenario++ {
		mode.Store(scenario)
		cfg := openBaoBindingEnrollmentFixture(server)
		entry := cfg.Enrollments[0]
		expected.Store(&entry)
		before := policyCalls.Load()
		wantPolicyCalls := int32(1)
		if scenario == 0 {
			wantPolicyCalls = 0
			readCredential := cfg.ReadCredential
			cfg.ReadCredential = func(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, endpoint string) (OpenBaoBindingEnrollmentCredential, error) {
				credential, err := readCredential(ctx, entry, endpoint)
				credential.Token = fixtureEnrollmentRoleToken
				return credential, err
			}
		}
		reader, err := NewOpenBaoBindingEnrollmentReader(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.ReadRolePolicy(t.Context(), entry)
		if !errors.Is(err, ErrUnavailable) || got != (OpenBaoBindingEnrollmentFacts{}) || policyCalls.Load()-before != wantPolicyCalls {
			t.Fatalf("non-authoritative native data produced facts, case %d", scenario)
		}
	}
}

func TestOpenBaoBindingEnrollmentNativeOpenBao(t *testing.T) {
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY for isolated OpenBao 2.7.3")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	directory := t.TempDir()
	admin := uuid.NewString()
	server := exec.CommandContext(t.Context(), binary, "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-tls-cert-dir="+directory, "-dev-listen-address="+address)
	server.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=128MiB", "BAO_DEV_ROOT_TOKEN_ID=" + admin}
	if err := server.Start(); err != nil {
		t.Fatal("could not start isolated OpenBao")
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	})
	var client *http.Client
	var certificate *x509.Certificate
	var roots *x509.CertPool
	origin := "https://" + address
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline) && t.Context().Err() == nil; time.Sleep(50 * time.Millisecond) {
		ca, err := os.ReadFile(filepath.Join(directory, "vault-ca.pem"))
		roots = x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(ca) {
			continue
		}
		client = &http.Client{Timeout: time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Get(origin + "/v1/sys/health")
		if err != nil {
			client.CloseIdleConnections()
			continue
		}
		var health map[string]any
		err = json.NewDecoder(response.Body).Decode(&health)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || health["version"] != "2.7.3" ||
			response.TLS == nil || len(response.TLS.PeerCertificates) == 0 {
			t.Fatal("fixture did not start as pinned OpenBao 2.7.3")
		}
		certificate = response.TLS.PeerCertificates[0]
		break
	}
	if certificate == nil {
		t.Fatal("isolated OpenBao TLS listener did not become ready")
	}
	defer client.CloseIdleConnections()
	scope := Scope{InstallationID: "native-fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	vault := vaultkv.Endpoint{Origin: origin, KVMount: "infra/database", AuthMode: vaultkv.AuthProtectedOAuth}
	const prefix = "infra/database/data/account/staging"
	binding := Config{Scope: scope, Vault: vault, VaultPathPrefix: prefix}.expectedBinding(Key{Scope: scope, RequestID: "primary"})
	entry := OpenBaoBindingIssuerEnrollment{Read: OpenBaoBindingRead{Scope: scope, Vault: vault,
		Path: strings.Replace(binding.Reference.Path, "/data/", "/subkeys/", 1), Version: "1"},
		Role: fixtureBindingIssuerRole, Policy: fixtureBindingIssuerPolicy}
	fixture := OpenBaoBindingEnrollmentReaderConfig{Scope: scope, Vault: vault, VaultPathPrefix: prefix, RootCAs: roots,
		ServerSPKISHA256: sha256.Sum256(certificate.RawSubjectPublicKeyInfo), Timeout: 3 * time.Second,
		Enrollments: []OpenBaoBindingIssuerEnrollment{entry}}
	adminCall := func(method, path string, value any) map[string]any {
		t.Helper()
		var body []byte
		if value != nil {
			var err error
			body, err = json.Marshal(value)
			if err != nil {
				t.Fatal("could not encode native test request")
			}
		}
		req, err := http.NewRequestWithContext(t.Context(), method, origin+"/v1/"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("could not create native test request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Vault-Token", admin)
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("native test request failed")
		}
		defer response.Body.Close()
		if response.StatusCode == http.StatusNoContent {
			return nil
		}
		var result map[string]any
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&result) != nil {
			t.Fatalf("native fixture failed at %s: HTTP %d", path, response.StatusCode)
		}
		return result
	}
	rolePath := openBaoBindingRoleReadPath + entry.Role
	policyPath := openBaoBindingPolicyReadPath + entry.Policy
	adminCall(http.MethodPost, rolePath, map[string]any{"allowed_policies": []string{entry.Policy}, "disallowed_policies": []string{"default"},
		"orphan": true, "renewable": false, "token_type": "service", "token_explicit_max_ttl": 30, "token_num_uses": 1, "token_no_default_policy": true})
	adminCall(http.MethodPost, policyPath, map[string]any{"policy": fmt.Sprintf("path %q { capabilities = [\"read\"] }", entry.Read.Path)})
	tokens := make(map[string]string)
	for name, path := range map[string]string{"fixture-read-role": rolePath, "fixture-read-policy": policyPath} {
		adminCall(http.MethodPost, openBaoBindingPolicyReadPath+name, map[string]string{"policy": fmt.Sprintf("path %q { capabilities = [\"read\"] }", path)})
		reply := adminCall(http.MethodPost, "auth/token/create", map[string]any{"policies": []string{name}, "ttl": "30s",
			"no_default_policy": true, "renewable": false, "num_uses": 1})
		auth, _ := reply["auth"].(map[string]any)
		token, _ := auth["client_token"].(string)
		if token == "" {
			t.Fatal("native fixture did not create scoped read credential")
		}
		tokens[path] = token
	}
	fixture.ReadCredential = func(_ context.Context, enrolled OpenBaoBindingIssuerEnrollment, path string) (OpenBaoBindingEnrollmentCredential, error) {
		return OpenBaoBindingEnrollmentCredential{Vault: enrolled.Read.Vault, Path: path, Token: tokens[path], ExpiresAt: time.Now().Add(time.Second)}, nil
	}
	reader, err := NewOpenBaoBindingEnrollmentReader(fixture)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.ReadRolePolicy(t.Context(), entry)
	if err != nil || got.Enrollment != entry || got.TokenExplicitMaxTTL != 30*time.Second || got.ObservedAt.IsZero() {
		role := adminCall(http.MethodGet, rolePath, nil)["data"]
		policy := adminCall(http.MethodGet, policyPath, nil)["data"]
		t.Fatalf("native OpenBao 2.7.3 enrollment failed: %v, role fields %v, policy fields %v", err, role, policy)
	}
}

func openBaoBindingEnrollmentFixture(server *httptest.Server) OpenBaoBindingEnrollmentReaderConfig {
	issuer, _, _ := openBaoBindingIssuerFixture(server)
	return OpenBaoBindingEnrollmentReaderConfig{Scope: issuer.Scope, Vault: issuer.Vault, VaultPathPrefix: issuer.VaultPathPrefix,
		RootCAs: issuer.RootCAs, ServerSPKISHA256: issuer.ServerSPKISHA256, Timeout: issuer.Timeout, Enrollments: issuer.Enrollments,
		ReadCredential: func(_ context.Context, entry OpenBaoBindingIssuerEnrollment, endpoint string) (OpenBaoBindingEnrollmentCredential, error) {
			token := fixtureEnrollmentRoleToken
			if endpoint == openBaoBindingPolicyReadPath+entry.Policy {
				token = fixtureEnrollmentPolicyToken
			}
			return OpenBaoBindingEnrollmentCredential{Vault: entry.Read.Vault, Path: endpoint, Token: token, ExpiresAt: time.Now().Add(time.Minute)}, nil
		},
	}
}

func fixtureMetadataRole(entry OpenBaoBindingIssuerEnrollment) map[string]any {
	return map[string]any{"name": entry.Role, "allowed_policies": []any{entry.Policy}, "disallowed_policies": []any{"default"},
		"allowed_policies_glob": []any{}, "disallowed_policies_glob": []any{}, "allowed_entity_aliases": []any{},
		"period": json.Number("0"), "token_period": json.Number("0"), "explicit_max_ttl": json.Number("0"), "token_explicit_max_ttl": json.Number("30"),
		"orphan": true, "path_suffix": "", "renewable": false, "token_type": "service", "token_no_default_policy": true, "token_num_uses": json.Number("1"),
		"bound_cidrs": []any{}, "token_bound_cidrs": []any{}, "token_strictly_bind_ip": false}
}

func fixtureMetadataPolicy(entry OpenBaoBindingIssuerEnrollment) map[string]any {
	return map[string]any{"name": entry.Policy, "policy": fmt.Sprintf("path %q { capabilities = [\"read\"] }", entry.Read.Path),
		"version": 3, "cas_required": true, "modified": time.Now().UTC().Format(time.RFC3339Nano),
		"allow_wildcards_in_identity_templates": false, "allow_slashes_in_identity_templates": false}
}

func writeOpenBaoEnrollmentFixture(t *testing.T, w http.ResponseWriter, data map[string]any, mount string, project bool) {
	t.Helper()
	reply := map[string]any{"request_id": "f00341c1-fad5-f6e6-13fd-235617f858a1", "lease_id": "", "lease_duration": 0, "renewable": false,
		"data": data, "auth": nil, "warnings": nil, "wrap_info": nil, "mount_type": mount}
	if project {
		for key, value := range data {
			reply[key] = value
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(reply); err != nil {
		t.Error(err)
	}
}
