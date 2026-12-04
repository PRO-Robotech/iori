// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	nativeRoleToken     = "hvs.role-metadata-fixture"
	nativeRoleNamespace = "isolated/iori"
	nativeRoleMount     = "installed/jwt"
)

func TestVaultRoleBackendReadsNativeMetadata(t *testing.T) {
	profile, grant := scopeFixture(t)
	for _, purpose := range []vaultkv.Purpose{vaultkv.PurposeRead, vaultkv.PurposeReference, vaultkv.PurposeWrite, vaultkv.PurposeRecover} {
		t.Run(string(purpose), func(t *testing.T) {
			req := grant
			req.Purpose = purpose
			switch purpose {
			case vaultkv.PurposeReference:
				req.Access.RPC, req.Operation = ioriv1.EnvironmentService_ValidateSpec_FullMethodName, vaultkv.OperationSubkeysRead
			case vaultkv.PurposeWrite, vaultkv.PurposeRecover:
				req.Access.RPC = ioriv1.ConfigService_Delete_FullMethodName
				req.Access.ExpectedVersion = req.Target.Version
				req.Access.IntentID, req.Target.RetireOperationID = scopeTestOp, scopeTestOp
				req.MarkerDigest = "sha256:" + strings.Repeat("a", 64)
				req.Operation = vaultkv.OperationCASCreate
				if purpose == vaultkv.PurposeRecover {
					req.Operation = vaultkv.OperationSubkeysRead
				}
				setScopeFixturePath(t, &req)
			}
			scope, err := Derive(req, profile)
			if err != nil {
				t.Fatal(err)
			}
			fixture := newNativeRoleFixture(t, profile, scope)

			present, err := fixture.backend.VerifyRole(t.Context(), scope)
			if err != nil || !present {
				t.Fatalf("verified pair = %v, %v", present, err)
			}
			fixture.checkRequests(fixture.rolePath, fixture.policyPath)

			fixture.mu.Lock()
			fixture.policyBody = fixture.policyPayload(t, scope, "path \"other\" { capabilities = [\"read\"] }")
			fixture.mu.Unlock()
			present, err = fixture.backend.VerifyRole(t.Context(), scope)
			if !errors.Is(err, ErrVaultRoleDrift) || present {
				t.Fatalf("stale pair = %v, %v", present, err)
			}
			fixture.checkRequests(fixture.rolePath, fixture.policyPath, fixture.rolePath, fixture.policyPath)
		})
	}
}

func TestVaultRoleBackendClosesOnDriftAndDependencyFailure(t *testing.T) {
	profile, grant := scopeFixture(t)
	scope, err := Derive(grant, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"audience expanded", "bound_audiences", []string{profile.VaultAudience, "neighbor"}},
		{"bearer subject changed", "bound_subject", "user:other"},
		{"claim matching changed", "bound_claims_type", "glob"},
		{"claim array", "bound_claims", map[string][]string{"account_id": {scope.AccountID}}},
		{"groups configured", "groups_claim", "roles"},
		{"claim mapping configured", "claim_mappings", map[string]string{"sub": "subject"}},
		{"user pointer configured", "user_claim_json_pointer", true},
		{"role type changed", "role_type", "oidc"},
		{"identity aliases configured", "alias_metadata", map[string]string{"principal": "other"}},
		{"extra policy", "token_policies", []string{scope.Policy, "default"}},
		{"default policy enabled", "token_no_default_policy", false},
		{"token reusable", "token_num_uses", 0},
		{"token type changed", "token_type", "default-service"},
		{"token periodic", "token_period", 5},
		{"token TTL changed", "token_ttl", 60},
		{"token TTL omitted", "token_ttl", nil},
		{"token TTL rounded", "token_ttl", json.Number("5.0000000000000001")},
		{"explicit maximum changed", "token_explicit_max_ttl", 60},
		{"maximum changed", "token_max_ttl", 60},
		{"expiration leeway defaulted", "expiration_leeway", 0},
		{"not before leeway defaulted", "not_before_leeway", 0},
		{"skew leeway defaulted", "clock_skew_leeway", 0},
		{"unknown extension", "future_grants", []string{"wide"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newNativeRoleFixture(t, profile, scope)
			data := nativeVaultTestJWTRole(scope)
			if tc.value == nil {
				delete(data, tc.field)
			} else {
				data[tc.field] = tc.value
			}
			fixture.mu.Lock()
			fixture.roleBody = nativeVaultTestJSON(t, map[string]any{"data": data})
			fixture.mu.Unlock()

			present, err := fixture.backend.VerifyRole(t.Context(), scope)
			if !errors.Is(err, ErrVaultRoleDrift) || present {
				t.Fatalf("drift result = %v, %v", present, err)
			}
			fixture.checkRequests(fixture.rolePath)
		})
	}
	for _, tc := range []struct {
		name      string
		update    func(*nativeRoleFixture)
		want      error
		onlyFirst bool
	}{
		{"missing role", func(f *nativeRoleFixture) { f.roleStatus, f.roleBody = 404, `{"errors":[]}` }, nil, false},
		{"missing policy", func(f *nativeRoleFixture) { f.policyStatus, f.policyBody = 404, `{"errors":[]}` }, nil, false},
		{"wrong mount", func(f *nativeRoleFixture) {
			f.roleStatus, f.roleBody = 404, `{"errors":["no handler for route"]}`
		}, vaultkv.ErrUnavailable, true},
		{"blocked policy", func(f *nativeRoleFixture) {
			f.policyStatus, f.policyBody = 403, `{"errors":["permission denied"]}`
		}, vaultkv.ErrUnavailable, false},
		{"sealed", func(f *nativeRoleFixture) {
			f.roleStatus, f.roleBody = 503, `{"errors":["Vault is sealed"]}`
		}, vaultkv.ErrUnavailable, true},
		{"non-Vault 404", func(f *nativeRoleFixture) { f.roleStatus, f.roleBody = 404, `{}` }, vaultkv.ErrUnavailable, true},
		{"duplicate claim", func(f *nativeRoleFixture) {
			f.roleBody = strings.Replace(f.roleBody, `"installation_id":`, `"installation_id":"other","installation_id":`, 1)
		}, vaultkv.ErrUnavailable, true},
		{"oversized response", func(f *nativeRoleFixture) {
			f.roleBody = strings.Repeat(" ", maxNativeVaultRoleResponse+1)
		}, vaultkv.ErrUnavailable, true},
		{"ACL wildcard", func(f *nativeRoleFixture) {
			f.policyBody = f.policyPayload(t, scope, fmt.Sprintf("path %q { capabilities = [\"read\"] }", scope.ACL.Path+"*"))
		}, ErrVaultRoleDrift, false},
		{"ACL additional capability", func(f *nativeRoleFixture) {
			f.policyBody = f.policyPayload(t, scope, fmt.Sprintf("path %q { capabilities = [\"read\", \"create\"] }", scope.ACL.Path))
		}, ErrVaultRoleDrift, false},
		{"ACL additional stanza", func(f *nativeRoleFixture) {
			f.policyBody = f.policyPayload(t, scope, fmt.Sprintf("path %q { capabilities = [\"read\"] } path \"*\" { capabilities = [\"read\"] }", scope.ACL.Path))
		}, ErrVaultRoleDrift, false},
		{"ACL additional parameters", func(f *nativeRoleFixture) {
			f.policyBody = f.policyPayload(t, scope, fmt.Sprintf("path %q { capabilities = [\"read\"] required_parameters = [\"profile\"] }", scope.ACL.Path))
		}, ErrVaultRoleDrift, false},
		{"ACL JSON has duplicate exact path", func(f *nativeRoleFixture) {
			f.policyBody = f.policyPayload(t, scope, fmt.Sprintf(`{"path":{%q:{"capabilities":["read"]},%q:{"capabilities":["read"]}}}`, scope.ACL.Path, scope.ACL.Path))
		}, ErrVaultRoleDrift, false},
		{"ACL different name", func(f *nativeRoleFixture) {
			f.policyBody = strings.ReplaceAll(f.policyBody, scope.Policy, "other")
		}, ErrVaultRoleDrift, false},
		{"missing role with drifted policy", func(f *nativeRoleFixture) {
			f.roleStatus, f.roleBody = 404, `{"errors":[]}`
			f.policyBody = f.policyPayload(t, scope, "path \"other\" { capabilities = [\"read\"] }")
		}, ErrVaultRoleDrift, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newNativeRoleFixture(t, profile, scope)
			fixture.mu.Lock()
			tc.update(fixture)
			fixture.mu.Unlock()
			present, err := fixture.backend.VerifyRole(t.Context(), scope)
			if present || !errors.Is(err, tc.want) {
				t.Fatalf("verified pair = %v, %v, want false, %v", present, err, tc.want)
			}
			if tc.onlyFirst {
				fixture.checkRequests(fixture.rolePath)
			} else {
				fixture.checkRequests(fixture.rolePath, fixture.policyPath)
			}
		})
	}
}

func TestVaultRoleBackendRequiresDerivedRoleClaim(t *testing.T) {
	profile, grant := scopeFixture(t)
	scope, err := Derive(grant, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, claim := range []string{"", "iori-r1-" + strings.Repeat("0", 64)} {
		fixture := newNativeRoleFixture(t, profile, scope)
		data := nativeVaultTestJWTRole(scope)
		boundClaims := data["bound_claims"].(map[string]string)
		if claim == "" {
			delete(boundClaims, "role")
		} else {
			boundClaims["role"] = claim
		}
		fixture.mu.Lock()
		fixture.roleBody = nativeVaultTestJSON(t, map[string]any{"data": data})
		fixture.mu.Unlock()
		present, err := fixture.backend.VerifyRole(t.Context(), scope)
		if present || !errors.Is(err, ErrVaultRoleDrift) {
			t.Fatalf("native role binding %q = %v, %v", claim, present, err)
		}
	}
	if _, exists := scope.RoleProfile.BoundClaims["role"]; exists {
		t.Fatal("native role binding mutated the digest preimage")
	}
}

func TestVaultRoleBackendRefusesInvalidScopeRedirectAndUntrustedTLS(t *testing.T) {
	profile, grant := scopeFixture(t)
	scope, err := Derive(grant, profile)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newNativeRoleFixture(t, profile, scope)
	for _, invalid := range []func(*Scope){
		func(s *Scope) { s.Role = "../config" },
		func(s *Scope) { s.Policy = "default" },
		func(s *Scope) { s.VaultPath += "/extra" },
		func(s *Scope) { s.VaultProfileDigest = "sha256:" + strings.Repeat("a", 64) },
		func(s *Scope) { s.RoleProfile.TokenNumUses++ },
	} {
		changed := scope
		invalid(&changed)
		if present, err := fixture.backend.VerifyRole(t.Context(), changed); present || !errors.Is(err, ErrScope) {
			t.Fatalf("invalid scope = %v, %v", present, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if present, err := fixture.backend.VerifyRole(ctx, scope); present || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("canceled scope = %v, %v", present, err)
	}
	fixture.checkRequests()

	var redirected atomic.Bool
	sink := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	t.Cleanup(sink.Close)
	fixture.mu.Lock()
	fixture.roleStatus, fixture.redirect = http.StatusTemporaryRedirect, sink.URL
	fixture.mu.Unlock()
	if present, err := fixture.backend.VerifyRole(t.Context(), scope); present || !errors.Is(err, vaultkv.ErrUnavailable) || redirected.Load() {
		t.Fatalf("redirected scope = %v, %v, followed %v", present, err, redirected.Load())
	}

	config := fixture.config
	config.Roots = x509.NewCertPool()
	backend, err := NewVaultRoleBackend(config)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if present, err := backend.VerifyRole(t.Context(), scope); present || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("untrusted TLS = %v, %v", present, err)
	}
	fixture.checkRequests(fixture.rolePath)
}

type nativeRoleFixture struct {
	t                              *testing.T
	backend                        *VaultRoleBackend
	config                         VaultRoleBackendConfig
	rolePath, policyPath           string
	roleStatus, policyStatus       int
	roleBody, policyBody, redirect string
	mu                             sync.Mutex
	requests                       []string
}

func newNativeRoleFixture(t *testing.T, profile Profile, scope Scope) *nativeRoleFixture {
	t.Helper()
	fixture := &nativeRoleFixture{
		t: t, rolePath: "/v1/auth/" + nativeRoleMount + "/role/" + scope.Role, policyPath: "/v1/sys/policies/acl/" + scope.Policy,
		roleStatus: http.StatusOK, policyStatus: http.StatusOK,
	}
	fixture.roleBody = nativeVaultTestJSON(t, map[string]any{"mount_type": "jwt", "data": nativeVaultTestJWTRole(scope)})
	fixture.policyBody = fixture.policyPayload(t, scope, fmt.Sprintf("path %q {\n\tcapabilities = [ %q ]\n}\n", scope.ACL.Path, scope.ACL.Capability))
	server := httptest.NewTLSServer(http.HandlerFunc(fixture.serve))
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	fixture.config = VaultRoleBackendConfig{
		Origin: server.URL, Namespace: nativeRoleNamespace, JWTMount: nativeRoleMount, Token: nativeRoleToken, Roots: roots, Profile: profile,
	}
	backend, err := NewVaultRoleBackend(fixture.config)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	fixture.backend = backend
	t.Cleanup(server.Close)
	t.Cleanup(backend.Close)
	return fixture
}

func (f *nativeRoleFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.URL.Path)
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.ContentLength != 0 ||
		r.Header.Get("Accept") != "application/json" || r.Header.Get("Cache-Control") != "no-cache, no-store" ||
		r.Header.Get("X-Vault-Token") != nativeRoleToken || r.Header.Get("X-Vault-Namespace") != nativeRoleNamespace ||
		r.Header.Get("Authorization") != "" || r.TLS == nil {
		f.t.Error("request left the Vault role metadata boundary")
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case f.rolePath:
		if f.redirect != "" {
			w.Header().Set("Location", f.redirect)
		}
		w.WriteHeader(f.roleStatus)
		_, _ = io.WriteString(w, f.roleBody)
	case f.policyPath:
		w.WriteHeader(f.policyStatus)
		_, _ = io.WriteString(w, f.policyBody)
	default:
		f.t.Errorf("unexpected Vault endpoint %q", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *nativeRoleFixture) checkRequests(want ...string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.requests, want) {
		f.t.Errorf("metadata paths = %q, want %q", f.requests, want)
	}
}

func nativeVaultTestJWTRole(scope Scope) map[string]any {
	profile := scope.RoleProfile
	claims := maps.Clone(profile.BoundClaims)
	claims["role"] = scope.Role
	return map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_subject": profile.BoundSubject, "bound_audiences": profile.BoundAudiences,
		"bound_claims_type": "string", "bound_claims": claims, "token_policies": []string{scope.Policy},
		"token_type": "service", "token_num_uses": 1, "token_no_default_policy": true, "token_period": 0,
		"token_ttl": profile.TokenTTL, "token_explicit_max_ttl": profile.TokenExplicitMaxTTL, "token_max_ttl": 0,
		"clock_skew_leeway": -1, "expiration_leeway": -1, "not_before_leeway": -1, "token_bound_cidrs": []string{},
		"groups_claim": "", "claim_mappings": nil, "oidc_scopes": nil, "allowed_redirect_uris": []string{},
		"user_claim_json_pointer": false, "verbose_oidc_logging": false, "max_age": 0, "alias_metadata": map[string]string{},
	}
}

func (*nativeRoleFixture) policyPayload(t *testing.T, scope Scope, policy string) string {
	t.Helper()
	return nativeVaultTestJSON(t, map[string]any{
		"name": scope.Policy, "policy": policy, "data": map[string]any{"name": scope.Policy, "policy": policy},
	})
}

func nativeVaultTestJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
