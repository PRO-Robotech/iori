// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	kubernetesAuthTestAccountUID = "a72a8558-67ed-4fd9-895a-f2605c91feab"
	kubernetesAuthTestPodUID     = "032e2991-bb6d-436b-91bb-b2b059c867c2"
)

func TestOpenBaoKubernetesAuthSeparatesCredentialsAndRefreshes(t *testing.T) {
	for _, mode := range []string{"proof", "reconcile"} {
		t.Run(mode, func(t *testing.T) {
			const namespace = "iori/security"
			var counts [2]atomic.Int32
			var writes atomic.Int32
			var revoked atomic.Bool
			var metadataJWT atomic.Value
			ready := make(chan struct{})
			var auth OpenBaoKubernetesAuth
			var data map[string]map[string]any
			var policy string
			var profileJWT string
			tokenFor := func(purpose vaultMetadataPurpose) string {
				roles := [2]OpenBaoKubernetesRole{auth.Metadata, auth.ProfileRead}
				return openBaoProjectionTestToken(roles[purpose].Role, counts[purpose].Load())
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				<-ready
				if req.TLS == nil || len(req.TLS.PeerCertificates) != 0 || req.Header.Get("X-Vault-Namespace") != namespace ||
					req.Header.Get("Authorization") != "" || req.URL.RawQuery != "" {
					t.Error("unexpected peer credentials or request scope")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if req.URL.Path == "/v1/auth/k8s-kind/login" {
					var body map[string]string
					if req.Method != http.MethodPost || req.Header.Get("X-Vault-Token") != "" ||
						req.Header.Get("X-Vault-No-Request-Forwarding") != "true" ||
						json.NewDecoder(req.Body).Decode(&body) != nil || len(body) != 2 {
						t.Error("unexpected login request")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					jwtByPurpose := [2]string{metadataJWT.Load().(string), profileJWT}
					for purpose, role := range [2]OpenBaoKubernetesRole{auth.Metadata, auth.ProfileRead} {
						if body["role"] == role.Role && body["jwt"] == jwtByPurpose[purpose] {
							counts[purpose].Add(1)
							writeKubernetesAuthTestLogin(w, role, tokenFor(vaultMetadataPurpose(purpose)))
							return
						}
					}
					t.Error("login used the wrong role or audience")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				policyPath := vaultACLPolicyPath + policy
				lookup := req.URL.Path == "/v1/identity/lookup/entity"
				purpose := vaultProfileRead
				if req.URL.Path == policyPath {
					purpose = vaultMetadataAccess
				}
				if req.Header.Get("X-Vault-Token") != tokenFor(purpose) {
					t.Error("request crossed lease purposes")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if req.Method == http.MethodPost && (req.URL.Path == policyPath || lookup) {
					if req.URL.Path == policyPath {
						writes.Add(1)
						if revoked.Load() {
							w.WriteHeader(http.StatusForbidden)
							_, _ = w.Write([]byte(req.Header.Get("X-Vault-Token")))
							return
						}
						var body map[string]any
						if json.NewDecoder(req.Body).Decode(&body) != nil || body["cas"] != float64(1) || body["cas_required"] != true {
							t.Error("writer omitted native CAS")
						}
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if reply := data[req.URL.Path]; reply != nil && req.Method == http.MethodGet {
					writeMetadataFixture(w, reply)
					return
				}
				t.Error("unexpected metadata request")
				w.WriteHeader(http.StatusBadRequest)
			}))
			server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
			server.StartTLS()
			t.Cleanup(server.Close)
			cfg, name, replies := openBaoMetadataFixtureData(t, server, namespace, "user:alice")
			policy, data = name, replies
			data[vaultACLPolicyPath+policy] = map[string]any{
				"name": policy, "policy": metadataFixturePolicy, "version": 1, "cas_required": false,
			}
			auth = kubernetesAuthTestConfig(t.TempDir(), mode, sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo))
			profileJWT = kubernetesAuthTestJWT(t, auth.ProfileRead, nil)
			metadataJWT.Store(kubernetesAuthTestJWT(t, auth.Metadata, nil))
			writeKubernetesAuthTestJWT(t, auth.Metadata.TokenFile, metadataJWT.Load().(string))
			writeKubernetesAuthTestJWT(t, auth.ProfileRead.TokenFile, profileJWT)
			cfg.KubernetesAuth = &auth
			cfg.KubernetesSessions = new(OpenBaoKubernetesSessions)
			close(ready)

			ctx := t.Context()
			client := mustKubernetesAuthTestClient(t, cfg)
			previous, err := client.ReadPolicy(ctx, policy)
			if err != nil || !previous.Found || previous.Version != 1 {
				t.Fatal("failed to read managed policy")
			}
			if err := client.VerifyProfile(ctx); err != nil {
				t.Fatal(err)
			}
			next := mustKubernetesAuthTestClient(t, cfg)
			if _, err := next.ReadPolicy(ctx, policy); err != nil || counts[vaultMetadataAccess].Load() != 1 {
				t.Fatal("same binding did not reuse the metadata lease")
			}
			response, err := next.request(ctx, http.MethodPost, "/v1/identity/lookup/entity", vaultProfileRead, []byte(`{}`))
			if err != nil || response.StatusCode != http.StatusNoContent || counts[vaultProfileRead].Load() != 1 {
				t.Fatal("profile token could not perform the native Identity lookup")
			}
			response.Body.Close()

			if mode == "proof" {
				if _, err := client.WritePolicy(ctx, previous, metadataFixturePolicy); !errors.Is(err, errVaultMetadataScope) {
					t.Fatal("proof client accepted a policy write")
				}
				if err := client.DeletePolicy(ctx, policy); !errors.Is(err, errVaultMetadataScope) || writes.Load() != 0 {
					t.Fatal("proof client sent a policy mutation")
				}
			} else {
				if written, err := client.WritePolicy(ctx, previous, metadataFixturePolicy); err != nil || written.Version != 2 {
					t.Fatal("reconcile client could not write a CAS-managed policy")
				}
				revoked.Store(true)
				if _, err := client.WritePolicy(ctx, previous, metadataFixturePolicy); err != errVaultMetadataIO ||
					writes.Load() != 2 || counts[vaultMetadataAccess].Load() != 1 {
					t.Fatal("denied mutation was retried or leaked server content")
				}
				if _, err := next.ReadPolicy(ctx, policy); err != nil || counts[vaultMetadataAccess].Load() != 2 {
					t.Fatal("403 did not invalidate the affected lease across clients")
				}
			}

			// Replace the credential while its old lease would still be valid.
			before := counts[vaultMetadataAccess].Load()
			metadataJWT.Store(kubernetesAuthTestJWT(t, auth.Metadata, func(claims map[string]any) { claims["jti"] = "rotation" }))
			writeKubernetesAuthTestJWT(t, auth.Metadata.TokenFile, metadataJWT.Load().(string))
			if _, err := next.ReadPolicy(ctx, policy); err != nil || counts[vaultMetadataAccess].Load() != before+1 {
				t.Fatal("rotated JWT did not replace the cached lease")
			}
			writeKubernetesAuthTestJWT(t, auth.Metadata.TokenFile, profileJWT)
			if _, err := client.ReadPolicy(ctx, policy); err != errVaultMetadataIO || counts[vaultMetadataAccess].Load() != before+1 {
				t.Fatal("swapped audience reused a cached token or reached login")
			}
			if err := next.VerifyProfile(ctx); err != nil || counts[vaultProfileRead].Load() != 1 {
				t.Fatal("rotation or revocation caused an unrelated login")
			}
		})
	}
}

func TestOpenBaoKubernetesAuthRejectsInvalidBinding(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	cfg, _, _ := openBaoMetadataFixtureData(t, server, "", "user:alice")
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	for _, test := range []struct {
		name   string
		change func(*VaultMetadataConfig, *OpenBaoKubernetesAuth)
	}{
		{"foreign mount", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.AuthMount = "kubernetes" }},
		{"missing peer pin", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.ServerSPKISHA256 = [32]byte{} }},
		{"shared token file", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.ProfileRead.TokenFile = a.Metadata.TokenFile }},
		{"relative token file", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.ProfileRead.TokenFile = "profile.jwt" }},
		{"missing trusted reader", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.ReadProjectedToken = nil }},
		{"legacy token", func(c *VaultMetadataConfig, _ *OpenBaoKubernetesAuth) { c.Token = "legacy-token" }},
		{"certificate login", func(c *VaultMetadataConfig, _ *OpenBaoKubernetesAuth) {
			c.CertificateAuth = new(OpenBaoCertificateAuth)
		}},
		{"proxy identity", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.Metadata.ServiceAccountName = "iori-proxy" }},
		{"default policy", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.Metadata.Policy = "default" }},
		{"wrong audience", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.ProfileRead.Audience = a.Metadata.Audience }},
		{"wrong namespace", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) {
			a.ProfileRead.ServiceAccountNamespace = "default"
		}},
		{"different identity", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) {
			a.ProfileRead.ServiceAccountName = openBaoKubernetesWriterServiceAccount
		}},
		{"different purpose", func(_ *VaultMetadataConfig, a *OpenBaoKubernetesAuth) { a.ProfileRead.Role = a.Metadata.Role }},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth := kubernetesAuthTestConfig(t.TempDir(), "proof", pin)
			input := cfg
			input.KubernetesAuth = &auth
			test.change(&input, &auth)
			if client, err := NewVaultMetadataClient(input); client != nil || err != errVaultMetadataConfig {
				t.Fatal("accepted invalid installation binding")
			}
		})
	}
}

func TestOpenBaoKubernetesSessionsRejectCredentialAndTrustDrift(t *testing.T) {
	var count atomic.Int32
	var role OpenBaoKubernetesRole
	ready := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		<-ready
		count.Add(1)
		if req.URL.Path == "/v1/auth/k8s-kind/login" {
			writeKubernetesAuthTestLogin(w, role, "hvs.lease")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[]}`))
	}))
	t.Cleanup(server.Close)
	cfg, name, _ := openBaoMetadataFixtureData(t, server, "", "user:alice")
	auth := kubernetesAuthTestConfig(t.TempDir(), "proof", sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo))
	role = auth.Metadata
	close(ready)
	writeKubernetesAuthTestJWT(t, auth.Metadata.TokenFile, kubernetesAuthTestJWT(t, auth.Metadata, nil))
	cfg.KubernetesAuth = &auth
	cfg.KubernetesSessions = new(OpenBaoKubernetesSessions)
	client := mustKubernetesAuthTestClient(t, cfg)
	var wait sync.WaitGroup
	for range 5 {
		wait.Go(func() {
			if _, err := client.ReadPolicy(t.Context(), name); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if count.Load() != 6 {
		t.Fatal("concurrent readers did not share one login")
	}

	wrong := cfg
	wrongAuth := auth
	wrongAuth.ServerSPKISHA256[0] ^= 1
	wrong.KubernetesAuth = &wrongAuth
	untrusted := mustKubernetesAuthTestClient(t, wrong)
	if _, err := untrusted.ReadPolicy(t.Context(), name); err != errVaultMetadataIO || count.Load() != 6 {
		t.Fatal("login or API used the wrong pinned server key")
	}

	// A different projected credential source cannot use the former lease.
	missing := cfg
	missingAuth := auth
	missingAuth.Metadata.TokenFile = filepath.Join(t.TempDir(), "missing.jwt")
	missing.KubernetesAuth = &missingAuth
	changed := mustKubernetesAuthTestClient(t, missing)
	if _, err := changed.ReadPolicy(t.Context(), name); err != errVaultMetadataIO || count.Load() != 6 {
		t.Fatal("missing credential fell back to a cached lease")
	}
	fresh := mustKubernetesAuthTestClient(t, cfg)
	if _, err := fresh.ReadPolicy(t.Context(), name); err != nil || count.Load() != 8 {
		t.Fatal("restoring the original binding resurrected its previous lease")
	}
}

func TestOpenBaoKubernetesAuthChecksJWTClaims(t *testing.T) {
	role := kubernetesAuthTestConfig(t.TempDir(), "proof", [32]byte{}).Metadata
	for _, test := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"valid", nil},
		{"alternate issuer", func(c map[string]any) { c["iss"] = "https://unknown.example" }},
		{"other subject", func(c map[string]any) { c["sub"] = "system:serviceaccount:prt-iori:iori-proxy" }},
		{"wrong audience", func(c map[string]any) { c["aud"] = []string{"other"} }},
		{"audience fan-out", func(c map[string]any) { c["aud"] = []string{role.Audience, "other"} }},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Second).Unix() }},
		{"wrong account UID", func(c map[string]any) {
			c["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]any)["uid"] = "missing"
		}},
		{"missing Pod", func(c map[string]any) { delete(c["kubernetes.io"].(map[string]any), "pod") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, valid := role.projectedJWT([]byte(kubernetesAuthTestJWT(t, role, test.change)), time.Now())
			if valid != (test.change == nil) {
				t.Fatal("unexpected projected JWT validation result")
			}
		})
	}
}

func TestOpenBaoKubernetesAuthChecksAuthorityAndLease(t *testing.T) {
	role := kubernetesAuthTestConfig(t.TempDir(), "reconcile", [32]byte{}).Metadata
	for _, test := range []struct {
		name, field string
		value       any
	}{
		{"valid", "", nil},
		{"default policy", "token_policies", []string{"default", role.Policy}},
		{"identity policy", "identity_policies", []string{"root"}},
		{"external policy", "external_namespace_policies", map[string]any{"foreign": []string{"root"}}},
		{"delegated token", "orphan", false},
		{"batch token", "token_type", "batch"},
		{"extended lease", "lease_duration", 31},
		{"missing TTL", "lease_duration", nil},
		{"unexpected uses", "num_uses", 1},
		{"other subject", "metadata", map[string]any{"role": role.Role, "service_account_name": role.ServiceAccountName,
			"service_account_namespace": role.ServiceAccountNamespace, "service_account_uid": kubernetesAuthTestPodUID}},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := kubernetesAuthTestLogin(role, "hvs.lease")
			if test.field != "" {
				body["auth"].(map[string]any)[test.field] = test.value
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			token, ttl := role.decodeToken(raw, kubernetesAuthTestAccountUID)
			if test.field == "" && (token != "hvs.lease" || ttl != 30*time.Second) {
				t.Fatal("valid service token was rejected")
			}
			if test.field != "" && (token != "" || ttl != 0) {
				t.Fatal("unexpected lease retained authority")
			}
		})
	}
	body, err := json.Marshal(kubernetesAuthTestLogin(role, "hvs.lease"))
	if err != nil {
		t.Fatal(err)
	}
	duplicate := strings.Replace(string(body), `"token_type":`, `"token_type":"batch","token_type":`, 1)
	if token, _ := role.decodeToken([]byte(duplicate), kubernetesAuthTestAccountUID); token != "" {
		t.Fatal("ambiguous OpenBao login response was accepted")
	}
}

func TestOpenBaoKubernetesLeasePairRejectsSharedBearerAndPodDrift(t *testing.T) {
	state := newOpenBaoKubernetesState()
	first := openBaoKubernetesLease{openBaoMetadataLease: openBaoMetadataLease{token: "hvs.metadata", expiresAt: time.Now().Add(time.Second)},
		pod: openBaoKubernetesPod{accountUID: kubernetesAuthTestAccountUID, podUID: kubernetesAuthTestPodUID}}
	if _, err := state.store(vaultMetadataAccess, first); err != nil {
		t.Fatal(err)
	}
	if _, err := state.store(vaultProfileRead, first); err != errVaultMetadataIO {
		t.Fatal("role pair accepted the same OpenBao bearer")
	}
	second := first
	second.token = "hvs.profile"
	second.pod.podUID = kubernetesAuthTestAccountUID
	if _, err := state.store(vaultProfileRead, second); err != errVaultMetadataIO {
		t.Fatal("role pair accepted credentials from different Pods")
	}
	second.pod = first.pod
	if _, err := state.store(vaultProfileRead, second); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	(&openBaoKubernetesCredentials{sessions: state}).invalidate(cancelled, vaultMetadataAccess, first.token)
	if state.leases[vaultMetadataAccess] != (openBaoKubernetesLease{}) || state.leases[vaultProfileRead] != second {
		t.Fatal("revoked metadata token survived on a canceled request or disturbed the profile lease")
	}
}

func mustKubernetesAuthTestClient(t *testing.T, cfg VaultMetadataConfig) *VaultMetadataClient {
	t.Helper()
	client, err := NewVaultMetadataClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func kubernetesAuthTestConfig(dir, mode string, pin [32]byte) OpenBaoKubernetesAuth {
	account := openBaoKubernetesProofServiceAccount
	if mode == "reconcile" {
		account = openBaoKubernetesWriterServiceAccount
	}
	binding := func(suffix string) OpenBaoKubernetesRole {
		name := "iori-projection-" + mode + "-" + suffix
		return OpenBaoKubernetesRole{Role: name, Policy: name, Audience: "vault://prt-iori/" + name,
			ServiceAccountNamespace: "prt-iori", ServiceAccountName: account, TokenFile: filepath.Join(dir, suffix+".jwt")}
	}
	return OpenBaoKubernetesAuth{AuthMount: "k8s-kind", ServerSPKISHA256: pin, ReadProjectedToken: func(path string, _ int) ([]byte, error) {
		return os.ReadFile(path)
	}, Metadata: binding("metadata"), ProfileRead: binding("profile")}
}

func kubernetesAuthTestJWT(t *testing.T, role OpenBaoKubernetesRole, change func(map[string]any)) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"aud": []string{role.Audience}, "sub": "system:serviceaccount:" + role.ServiceAccountNamespace + ":" + role.ServiceAccountName,
		"iss": openBaoKubernetesIssuer, "exp": now.Add(10 * time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(),
		"kubernetes.io": map[string]any{"namespace": role.ServiceAccountNamespace,
			"serviceaccount": map[string]any{"name": role.ServiceAccountName, "uid": kubernetesAuthTestAccountUID},
			"pod":            map[string]any{"name": "test-pod", "uid": kubernetesAuthTestPodUID}},
	}
	if change != nil {
		change(claims)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(raw) + ".c2lnbmF0dXJl"
}

func writeKubernetesAuthTestJWT(t *testing.T, path, jwt string) {
	t.Helper()
	if err := os.WriteFile(path+".next", []byte(jwt), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
}

func writeKubernetesAuthTestLogin(w http.ResponseWriter, role OpenBaoKubernetesRole, token string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(kubernetesAuthTestLogin(role, token))
}

func kubernetesAuthTestLogin(role OpenBaoKubernetesRole, token string) map[string]any {
	return map[string]any{
		"request_id": metadataFixtureDirect, "lease_id": "", "renewable": false, "lease_duration": 0, "mount_type": "kubernetes",
		"auth": map[string]any{
			"client_token": token, "accessor": "accessor", "entity_id": metadataFixtureEntityID,
			"lease_duration": 30, "token_type": "service", "num_uses": 0, "renewable": true, "orphan": true,
			"policies": []string{role.Policy}, "token_policies": []string{role.Policy}, "identity_policies": []string{},
			"metadata": map[string]any{"role": role.Role, "service_account_name": role.ServiceAccountName,
				"service_account_namespace": role.ServiceAccountNamespace, "service_account_uid": kubernetesAuthTestAccountUID},
		},
	}
}
