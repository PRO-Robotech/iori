// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVaultRoleBackendNativeVault(t *testing.T) {
	binary := os.Getenv("IORI_VAULT_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_VAULT_NATIVE_BINARY to run against isolated Vault Community 1.21.4")
	}
	fixture := startNativeRoleVault(t, binary)
	evidence := newIssuerFixture(t, false)
	evidence.issuer.now = time.Now
	profile, scope := evidence.config.Profile, evidence.scope
	const mount = "iori-fixture"
	rolePath, policyPath := "auth/"+mount+"/role/"+scope.Role, "sys/policies/acl/"+scope.Policy
	fixture.admin(http.MethodPost, "sys/auth/"+mount, map[string]any{"type": "jwt"})
	fixture.admin(http.MethodPost, "sys/mounts/"+profile.KVMount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	fixture.admin(http.MethodPost, scope.ACL.Path, map[string]any{"data": map[string]string{"fixture": "synthetic"}})
	reader := fixture.credential("metadata-reader", fmt.Sprintf("path %q { capabilities = [\"read\"] }\npath %q { capabilities = [\"read\"] }", rolePath, policyPath))
	backend, err := NewVaultRoleBackend(VaultRoleBackendConfig{
		Origin: fixture.origin, JWTMount: mount, Token: reader, Roots: fixture.roots, Profile: profile,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.Close)

	t.Run("missing", func(t *testing.T) {
		if present, err := backend.VerifyRole(t.Context(), scope); err != nil || present {
			t.Fatalf("native missing pair = %v, %v", present, err)
		}
	})
	policy := fmt.Sprintf("// Iori policy\npath %q /* literal */ {\n # Exact capability\n capabilities = [%q,]\n}\n", scope.ACL.Path, scope.ACL.Capability)
	fixture.admin(http.MethodPost, policyPath, map[string]string{"policy": policy})
	role := nativeVaultTestJWTRole(scope)
	for _, key := range []string{"claim_mappings", "oidc_scopes", "allowed_redirect_uris", "alias_metadata", "groups_claim"} {
		delete(role, key)
	}
	fixture.admin(http.MethodPost, rolePath, role)
	t.Run("verified_pair", func(t *testing.T) {
		if present, err := backend.VerifyRole(t.Context(), scope); err != nil || !present {
			t.Fatalf("native verified pair = %v, %v", present, err)
		}
	})
	t.Run("verified_json_policy", func(t *testing.T) {
		fixture := *fixture
		fixture.t = t
		raw := nativeVaultTestJSON(t, map[string]any{"path": map[string]any{scope.ACL.Path: map[string]any{"capabilities": []string{scope.ACL.Capability}}}})
		fixture.admin(http.MethodPost, policyPath, map[string]string{"policy": raw})
		if present, err := backend.VerifyRole(t.Context(), scope); err != nil || !present {
			t.Fatalf("native verified JSON ACL = %v, %v", present, err)
		}
	})
	t.Run("signed_proof_through_mtls", func(t *testing.T) {
		config := proofOwnerFixture(evidence)
		handler, err := NewRoleProofOwner(config, backend)
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewRoleOwner(scope.InstallationID, config.ExchangeCaller, profile.VaultProfileDigest, roleOwnerTestTLS(t, handler.ServeHTTP))
		if err != nil {
			t.Fatal(err)
		}
		request := roleOwnerTestRequest(scope, config.ExchangeCaller)
		window := evidenceWindow{started: request.StartedAt, deadline: request.Deadline, expires: request.Deadline.Truncate(time.Second)}
		metadata, err := evidence.issuer.signMetadata(scope, window, sha256.Sum256([]byte("native role test actor")))
		if err != nil {
			t.Fatal(err)
		}
		request.MetadataHash = taggedSHA256([]byte(metadata.jws))
		signed, err := client.ReadBackRole(t.Context(), request)
		if err != nil {
			t.Fatalf("native Vault read-back over mTLS: %v", err)
		}
		if proof, ok := evidence.issuer.verifyRole(scope, window, metadata, signed); !ok || proof.jti == metadata.jti {
			t.Fatal("Iori issuer did not verify the native Vault role proof")
		}
	})

	t.Run("reader_has_no_data_or_write_access", func(t *testing.T) {
		fixture := *fixture
		fixture.t = t
		for _, request := range []struct{ method, path string }{
			{http.MethodGet, scope.ACL.Path},
			{http.MethodGet, profile.KVMount + "/subkeys/" + scope.VaultPath},
			{http.MethodPost, rolePath},
			{http.MethodPost, policyPath},
		} {
			if status, _ := fixture.call(request.method, request.path, reader, nil); status != http.StatusForbidden {
				t.Errorf("metadata credential request %s %s returned %d", request.method, request.path, status)
			}
		}
	})

	t.Run("identity_role_drift", func(t *testing.T) {
		fixture := *fixture
		fixture.t = t
		role["groups_claim"] = "external_groups"
		fixture.admin(http.MethodPost, rolePath, role)
		if present, err := backend.VerifyRole(t.Context(), scope); present || !errors.Is(err, ErrVaultRoleDrift) {
			t.Fatalf("native drifted role = %v, %v", present, err)
		}
		role["groups_claim"] = ""
		fixture.admin(http.MethodPost, rolePath, role)
	})
	t.Run("policy_drift", func(t *testing.T) {
		fixture := *fixture
		fixture.t = t
		fixture.admin(http.MethodPost, policyPath, map[string]string{"policy": policy + "\npath \"other\" { capabilities = [\"read\"] }"})
		if present, err := backend.VerifyRole(t.Context(), scope); present || !errors.Is(err, ErrVaultRoleDrift) {
			t.Fatalf("native drifted ACL = %v, %v", present, err)
		}
	})
	t.Run("native_policy_create_requires_update", func(t *testing.T) {
		fixture := *fixture
		fixture.t = t
		const path = "sys/policies/acl/unrelated-test-policy"
		createOnly := fixture.credential("creation-only", fmt.Sprintf("path %q { capabilities = [\"create\"] }", path))
		update := fixture.credential("update-exact", fmt.Sprintf("path %q { capabilities = [\"update\"] }", path))
		if status, _ := fixture.call(http.MethodPost, path, createOnly, map[string]string{"policy": policy}); status != http.StatusForbidden {
			t.Fatalf("native policy creation with create only returned %d", status)
		}
		if status, _ := fixture.call(http.MethodPost, path, update, map[string]string{"policy": policy}); status != http.StatusNoContent {
			t.Fatalf("native policy creation with update returned %d", status)
		}
		other := "path \"synthetic\" { capabilities = [\"read\"] }"
		if status, _ := fixture.call(http.MethodPost, path, update, map[string]string{"policy": other}); status != http.StatusNoContent {
			t.Fatalf("same update capability overwrite returned %d", status)
		}
		reply := fixture.admin(http.MethodGet, path, nil)
		pair, _ := reply["data"].(map[string]any)
		if pair["policy"] != other {
			t.Fatal("native update capability did not replace the live policy")
		}
	})
}

type nativeRoleVault struct {
	t                 *testing.T
	origin, rootToken string
	roots             *x509.CertPool
	client            *http.Client
}

func startNativeRoleVault(t *testing.T, binary string) *nativeRoleVault {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	dir := t.TempDir()
	rootToken := uuid.NewString()
	command := exec.CommandContext(t.Context(), binary, "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-tls-cert-dir="+dir, "-dev-listen-address="+address)
	command.Env = []string{"VAULT_DEV_ROOT_TOKEN_ID=" + rootToken}
	if err := command.Start(); err != nil {
		t.Fatal("cannot start isolated Vault")
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})

	origin := "https://" + address
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && t.Context().Err() == nil; {
		cert, err := os.ReadFile(filepath.Join(dir, "vault-ca.pem"))
		roots := x509.NewCertPool()
		if err == nil && roots.AppendCertsFromPEM(cert) {
			client := &http.Client{Timeout: 500 * time.Millisecond, Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			}}
			fixture := &nativeRoleVault{t: t, origin: origin, rootToken: rootToken, roots: roots, client: client}
			if status, health := fixture.call(http.MethodGet, "sys/health", "", nil); status == http.StatusOK {
				t.Cleanup(client.CloseIdleConnections)
				if health["version"] != "1.21.4" {
					t.Fatalf("unexpected native Vault version %v", health["version"])
				}
				t.Logf("isolated TLS Vault Community %v", health["version"])
				return fixture
			}
			client.CloseIdleConnections()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("isolated native Vault did not become ready")
	return nil
}

func (f *nativeRoleVault) call(method, path, token string, input any) (int, map[string]any) {
	f.t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		f.t.Fatal("cannot encode fixture input")
	}
	request, err := http.NewRequestWithContext(f.t.Context(), method, f.origin+"/v1/"+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal("cannot build fixture request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Vault-Token", token)
	result, err := f.client.Do(request)
	if err != nil {
		return 0, nil
	}
	defer result.Body.Close()
	var reply map[string]any
	_ = json.NewDecoder(result.Body).Decode(&reply)
	return result.StatusCode, reply
}

func (f *nativeRoleVault) admin(method, path string, input any) map[string]any {
	f.t.Helper()
	status, reply := f.call(method, path, f.rootToken, input)
	if status != http.StatusOK && status != http.StatusNoContent {
		f.t.Fatalf("fixture provisioning %s %s returned %d", method, path, status)
	}
	return reply
}

func (f *nativeRoleVault) credential(name, policy string) string {
	f.t.Helper()
	f.admin(http.MethodPost, "sys/policies/acl/"+name, map[string]string{"policy": policy})
	reply := f.admin(http.MethodPost, "auth/token/create", map[string]any{
		"policies": []string{name}, "no_default_policy": true, "ttl": "5m",
	})
	auth, _ := reply["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	if token == "" {
		f.t.Fatal("native fixture did not issue the scoped metadata credential")
	}
	return token
}
