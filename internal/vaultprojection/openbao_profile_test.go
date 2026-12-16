// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	openBaoFixtureMount  = "/v1/sys/mounts/auth/iori-jwt"
	openBaoFixtureConfig = "/v1/auth/iori-jwt/config"
	openBaoFixtureRole   = "/v1/auth/iori-jwt/role/iori-inline"
)

func TestOpenBaoReadsInstalledRoleAndExactAlias(t *testing.T) {
	for _, tc := range []struct {
		name, namespace, subject string
	}{
		{"root namespace human", "", "user:alice"},
		{"nested namespace service account", "iori/security", "service_account:app"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, name := openBaoMetadataFixture(t, tc.namespace, tc.subject, nil)
			client, err := NewVaultMetadataClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			if !cfg.OpenBao.AllowsAudience("urn:vault:workload") || cfg.OpenBao.AllowsAudience("urn:vault:other") {
				t.Fatal("wrong advertised audience set")
			}
			// The constructor must own the exact audience and signer sets.
			cfg.OpenBao.Audiences[0] = "urn:vault:other"
			cfg.OpenBao.SupportedAlgorithms[0] = "none"
			if err := client.VerifyProfile(t.Context()); err != nil {
				t.Fatal(err)
			}
			got, found, err := client.ReadSubject(t.Context(), tc.subject)
			want := []string{"ancestor-policy", "direct-policy", name}
			if err != nil || !found || got.EntityID != metadataFixtureEntityID || !slices.Equal(got.EffectivePolicies, want) {
				t.Fatalf("subject = %+v, %v, %v, want %v", got, found, err, want)
			}
		})
	}
}

func TestOpenBaoReadsTheExactHumanPolicyRole(t *testing.T) {
	const audience = "urn:vault:human"
	const clientID = "vault-fixture-client"
	installation := metadataFixtureKey().InstallationID
	for _, test := range []struct {
		name, field string
		value       any
	}{
		{name: "exact template"},
		{"other installation policy", "token_policies", []string{openBaoHumanPolicyPrefix("neighbor") + "{{.sub}}"}},
		{"mutable claim", "token_policies", []string{openBaoHumanPolicyPrefix(installation) + "{{.email}}"}},
		{"additional policy", "token_policies", []string{openBaoHumanPolicyPrefix(installation) + "{{.sub}}", "another"}},
		{"other client", "bound_claims", map[string]string{"client_id": "another", "kaname_principal_type": "user"}},
		{"other principal", "bound_claims", map[string]string{"client_id": clientID, "kaname_principal_type": "service_account"}},
		{"wildcard claims", "bound_claims_type", "glob"},
		{"additional audience", "bound_audiences", []string{audience, "urn:vault:other"}},
		{"default policy", "token_no_default_policy", false},
		{"legacy role", "token_policies_template_claims", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, _ := openBaoMetadataFixture(t, "", "user:alice", func(replies map[string]map[string]any) {
				role := replies[openBaoFixtureRole]
				role["bound_audiences"] = []string{audience}
				role["bound_claims_type"] = "string"
				role["bound_claims"] = map[string]string{"client_id": clientID, "kaname_principal_type": "user"}
				role["token_policies_template_claims"] = true
				role["token_policies"] = []string{openBaoHumanPolicyPrefix(installation) + "{{.sub}}"}
				if test.field != "" {
					role[test.field] = test.value
				}
			})
			cfg.OpenBao.Audiences = []string{audience}
			cfg.OpenBao.HumanTokenPolicies = &OpenBaoHumanTokenPolicies{InstallationID: installation, ClientID: clientID}
			cfg.SubjectEntityIDs = nil
			client, err := NewVaultMetadataClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			if err := client.VerifyProfile(t.Context()); (test.field == "" && err != nil) ||
				(test.field != "" && !errors.Is(err, errVaultMetadataDrift)) {
				t.Fatalf("unexpected human role readback result: %v", err)
			}
			if _, found, err := client.ReadSubject(t.Context(), "user:usr00000000000000001"); found || err != nil {
				t.Fatal("role readback established an unverified identity")
			}
		})
	}
	const id = "usr00000000000000001"
	if got := OpenBaoHumanPolicyName("fixture", "user:"+id); got != openBaoHumanPolicyPrefix("fixture")+id ||
		OpenBaoHumanPolicyName("fixture", "service_account:"+id) != "" ||
		OpenBaoHumanPolicyName("fixture", "user:email@example.test") != "" ||
		OpenBaoHumanPolicyName("", "user:"+id) != "" {
		t.Fatal("native human policy accepted a different installation or subject shape")
	}
}

func TestOpenBaoReadsTheDedicatedWorkloadRole(t *testing.T) {
	const (
		mount    = "/v1/sys/mounts/auth/iori-workload"
		config   = "/v1/auth/iori-workload/config"
		role     = "/v1/auth/iori-workload/role/kaname"
		audience = "urn:vault:dedicated-workload"
	)
	for _, tc := range []struct {
		name, path, field string
		value             any
	}{
		{name: "exact workload role"},
		{"replaced mount", mount, "accessor", "auth_jwt_replaced"},
		{"other issuer", config, "bound_issuer", "https://foreign.example"},
		{"browser audience", role, "bound_audiences", []string{"urn:vault:human"}},
		{"browser principal", role, "bound_claims", map[string]string{"kaname_principal_type": "user"}},
		{"shared principal key", role, "token_policies", []string{"iori-workload-v1-{{.sub}}"}},
		{"static token policy", role, "token_policies_template_claims", false},
		{"default policy", role, "token_no_default_policy", false},
		{"nonliteral bound claim", role, "bound_claims_type", "glob"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := openBaoMetadataFixture(t, "", "user:alice", func(replies map[string]map[string]any) {
				replies[mount] = maps.Clone(replies[openBaoFixtureMount])
				replies[mount]["accessor"] = "auth_jwt_workload"
				replies[config] = maps.Clone(replies[openBaoFixtureConfig])
				replies[role] = maps.Clone(replies[openBaoFixtureRole])
				replies[role]["bound_audiences"] = []string{audience}
				replies[role]["user_claim"] = "kaname_sa_key_id"
				replies[role]["bound_claims"] = map[string]string{"kaname_principal_type": "service_account"}
				replies[role]["bound_claims_type"] = "string"
				replies[role]["token_policies_template_claims"] = true
				replies[role]["token_policies"] = []string{"iori-workload-v1-{{.kaname_sa_key_id}}"}
				if tc.path != "" {
					replies[tc.path][tc.field] = tc.value
				}
			})
			profile := *cfg.OpenBao
			profile.AuthMount, profile.Role, profile.MountAccessor = "iori-workload", "kaname", "auth_jwt_workload"
			profile.Audiences = []string{audience}
			cfg.OpenBaoWorkload = &profile
			cfg.WorkloadClients = map[string]string{"service_account:sva0123456789abcdefg": "soc0123456789abcdefg"}
			client, err := NewVaultMetadataClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			if err := client.VerifyWorkloadProfile(t.Context()); (tc.path == "" && err != nil) ||
				(tc.path != "" && !errors.Is(err, errVaultMetadataDrift)) {
				t.Fatalf("invalid native workload read-back result: %v", err)
			}
			if err := client.DeletePolicy(t.Context(), "iori-workload-v1-soc0123456789abcdefg"); !errors.Is(err, errVaultMetadataScope) {
				t.Fatalf("workload policy deletion escaped the write boundary: %v", err)
			}
		})
	}
}

func TestOpenBaoReadbackPinsTheLiveAliasID(t *testing.T) {
	const subject = "user:alice"
	for _, tc := range []struct {
		name, installedAlias string
		wantFound            bool
	}{
		{"same alias", metadataFixtureAliasID, true},
		{"replaced alias", "10000000-0000-4000-8000-000000000099", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := openBaoMetadataFixture(t, "", subject, nil)
			cfg.SubjectAliasIDs = map[string]string{subject: tc.installedAlias}
			client, err := NewVaultMetadataClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			_, found, err := client.ReadSubject(t.Context(), subject)
			if tc.wantFound {
				if err != nil || !found {
					t.Fatalf("expected installed alias, got found=%v, err=%v", found, err)
				}
			} else if found || !errors.Is(err, errVaultMetadataDrift) {
				t.Fatalf("the alias differs from the pinned one, got found=%v, err=%v", found, err)
			}
		})
	}
}

func TestOpenBaoRejectsNativeProfileAndIdentityDrift(t *testing.T) {
	for _, tc := range []struct {
		name, path, section, field string
		value                      any
	}{
		{"mount accessor", openBaoFixtureMount, "", "accessor", "auth_jwt_wrong"},
		{"case insensitive aliases", openBaoFixtureMount, "config", "case_sensitive_alias", false},
		{"audit JWT in plaintext", openBaoFixtureMount, "config", "audit_non_hmac_request_keys", []string{"jwt"}},
		{"audit token in plaintext", openBaoFixtureMount, "config", "audit_non_hmac_response_keys", []string{"client_token"}},
		{"foreign issuer", openBaoFixtureConfig, "", "bound_issuer", "https://foreign.example"},
		{"foreign JWKS URL", openBaoFixtureConfig, "", "jwks_url", "https://foreign.example/jwks"},
		{"foreign JWKS CA", openBaoFixtureConfig, "", "jwks_ca_pem", "foreign certificate"},
		{"extra signing algorithm", openBaoFixtureConfig, "", "jwt_supported_algs", []string{"RS256", "EdDSA", "RS384"}},
		{"override TLS hostname", openBaoFixtureConfig, "", "override_allowed_server_names", []string{"foreign.example"}},
		{"default role", openBaoFixtureConfig, "", "default_role", "unscoped"},
		{"extra audience", openBaoFixtureRole, "", "bound_audiences", []string{"urn:vault:human", "urn:vault:workload", "urn:vault:other"}},
		{"missing workload audience", openBaoFixtureRole, "", "bound_audiences", []string{"urn:vault:human"}},
		{"alternate subject claim", openBaoFixtureRole, "", "user_claim", "email"},
		{"external groups claim", openBaoFixtureRole, "", "groups_claim", "groups"},
		{"extra token policy", openBaoFixtureRole, "", "token_policies", []string{"wildcard"}},
		{"default token policy", openBaoFixtureRole, "", "token_no_default_policy", false},
		{"extendable lifetime", openBaoFixtureRole, "", "token_explicit_max_ttl", 60},
		{"periodic token", openBaoFixtureRole, "", "token_period", 12},
		{"missing reported period", openBaoFixtureRole, "", "token_period", nil},
		{"expired token grace period", openBaoFixtureRole, "", "expiration_leeway", 0},
		{"verbose auth logs", openBaoFixtureRole, "", "verbose_oidc_logging", true},
		{"alias subject case", metadataFixtureAlias, "", "name", "Alice"},
		{"alias from another mount", metadataFixtureAlias, "", "mount_accessor", "auth_jwt_other"},
		{"alias namespace", metadataFixtureAlias, "", "namespace_id", "elsewhere"},
		{"group namespace", metadataFixtureGroup + metadataFixtureDirect, "", "namespace_id", "elsewhere"},
		{"managed policy in group", metadataFixtureGroup + metadataFixtureDirect, "", "policies", []string{PolicyName(metadataFixtureKey())}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const subject = "user:alice"
			cfg, _ := openBaoMetadataFixture(t, "iori/security", subject, func(replies map[string]map[string]any) {
				fields := replies[tc.path]
				if tc.section != "" {
					fields = fields[tc.section].(map[string]any)
				}
				if tc.value == nil {
					delete(fields, tc.field)
				} else {
					fields[tc.field] = tc.value
				}
			})
			client, err := NewVaultMetadataClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			if strings.HasPrefix(tc.path, "/v1/identity/") {
				_, found, err := client.ReadSubject(t.Context(), subject)
				if found || !errors.Is(err, errVaultMetadataDrift) {
					t.Fatalf("identity found = %v, err = %v, want drift", found, err)
				}
			} else if err := client.VerifyProfile(t.Context()); !errors.Is(err, errVaultMetadataDrift) {
				t.Fatalf("verify = %v, want drift", err)
			}
		})
	}
}

func TestOpenBaoRequiresAnExplicitProfile(t *testing.T) {
	base, _ := openBaoMetadataFixture(t, "", "user:alice", nil)
	for _, tc := range []struct {
		name   string
		change func(*VaultMetadataConfig)
	}{
		{"ambiguous backend", func(cfg *VaultMetadataConfig) { cfg.Profile.Name = "oauth" }},
		{"unsafe mount path", func(cfg *VaultMetadataConfig) { cfg.OpenBao.AuthMount = "nested/iori-jwt" }},
		{"unsafe role path", func(cfg *VaultMetadataConfig) { cfg.OpenBao.Role = "../unscoped" }},
		{"changed mount under same digest", func(cfg *VaultMetadataConfig) { cfg.OpenBao.AuthMount = "other-jwt" }},
		{"changed role under same digest", func(cfg *VaultMetadataConfig) { cfg.OpenBao.Role = "other-inline" }},
		{"changed revision under same digest", func(cfg *VaultMetadataConfig) { cfg.OpenBao.RevisionDigest = "sha256:" + strings.Repeat("b", 64) }},
		{"missing revision digest", func(cfg *VaultMetadataConfig) { cfg.OpenBao.RevisionDigest = "" }},
		{"missing JWKS roots", func(cfg *VaultMetadataConfig) { cfg.OpenBao.JWKSCAPEM = "" }},
		{"duplicate audiences", func(cfg *VaultMetadataConfig) { cfg.OpenBao.Audiences = []string{"urn:vault:x", "urn:vault:x"} }},
		{"duplicate algorithms", func(cfg *VaultMetadataConfig) { cfg.OpenBao.SupportedAlgorithms = []string{"RS256", "RS256"} }},
		{"unbounded token", func(cfg *VaultMetadataConfig) { cfg.OpenBao.TokenTTLSeconds = 0 }},
		{"nonnative namespace", func(cfg *VaultMetadataConfig) { cfg.OpenBao.NamespaceID = "foreign" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, openBao := base, *base.OpenBao
			cfg.OpenBao = &openBao
			tc.change(&cfg)
			if client, err := NewVaultMetadataClient(cfg); !errors.Is(err, errVaultMetadataConfig) || client != nil {
				t.Fatalf("expected invalid profile, got %v", err)
			}
		})
	}
}

func openBaoMetadataFixture(t *testing.T, namespace, subject string, change func(map[string]map[string]any)) (VaultMetadataConfig, string) {
	t.Helper()
	const metadataToken, profileToken = "hvs.openbao-metadata", "hvs.openbao-profile"
	var replies map[string]map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantToken := metadataToken
		if r.URL.Path == openBaoFixtureMount || r.URL.Path == openBaoFixtureConfig || r.URL.Path == openBaoFixtureRole ||
			r.URL.Path == "/v1/sys/mounts/auth/iori-workload" || strings.HasPrefix(r.URL.Path, "/v1/auth/iori-workload/") {
			wantToken = profileToken
		}
		data, ok := replies[r.URL.Path]
		if !ok || r.Method != http.MethodGet || r.Header.Get("X-Vault-Token") != wantToken ||
			r.Header.Get("X-Vault-Namespace") != namespace || r.Header.Get("X-Vault-Forward") != "active-node" {
			t.Errorf("unexpected OpenBao metadata request for %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == openBaoFixtureMount {
			// OpenBao exposes the same auth mount at the top level and under data.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "accessor": data["accessor"], "config": data["config"]})
			return
		}
		writeMetadataFixture(w, data)
	}))
	t.Cleanup(server.Close)
	config, policy, data := openBaoMetadataFixtureData(t, server, namespace, subject)
	replies = data
	if change != nil {
		change(replies)
	}
	config.Token, config.ProfileReadToken = metadataToken, profileToken
	return config, policy
}

func openBaoMetadataFixtureData(t *testing.T, server *httptest.Server, namespace, subject string) (
	VaultMetadataConfig, string, map[string]map[string]any,
) {
	t.Helper()
	key := metadataFixtureKey()
	key.SubjectID = subject
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	namespaceID := "root"
	if namespace != "" {
		namespaceID = "nsA0"
	}
	profile := &OpenBaoJWTProfile{
		AuthMount: "iori-jwt", MountAccessor: "auth_jwt_f3ff9221", NamespaceID: namespaceID, Role: "iori-inline",
		Issuer: "https://iam.example", JWKSURL: "https://iam.example/jwks",
		JWKSCAPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		RevisionDigest: "sha256:" + strings.Repeat("a", 64),
		Audiences:      []string{"urn:vault:workload", "urn:vault:human"}, SupportedAlgorithms: []string{"RS256", "EdDSA"}, TokenTTLSeconds: 5,
	}
	endpoint := vaultkv.Endpoint{Origin: server.URL, Namespace: namespace, KVMount: "vault-kv", AuthMode: vaultkv.AuthProtectedOAuth}
	key.ProfileDigest = vaultkv.OpenBaoProfileDigest(endpoint, profile.AuthMount, profile.Role, profile.RevisionDigest)
	if !key.Valid() {
		t.Fatal("invalid fixture profile identity")
	}
	policy := PolicyName(key)
	replies := metadataFixtureReplies(policy)
	delete(replies, metadataFixtureProfile)
	delete(replies, metadataFixtureAgent)
	replies[openBaoFixtureMount] = map[string]any{
		"accessor": profile.MountAccessor, "type": "jwt", "local": false,
		"config": map[string]any{"case_sensitive_alias": true, "token_type": "default-service"},
	}
	replies[openBaoFixtureConfig] = map[string]any{
		"bound_issuer": profile.Issuer, "default_role": "", "jwks_url": profile.JWKSURL, "jwks_ca_pem": profile.JWKSCAPEM,
		"jwt_supported_algs": []string{"EdDSA", "RS256"}, "jwt_validation_pubkeys": []string{}, "oidc_discovery_url": "",
	}
	replies[openBaoFixtureRole] = map[string]any{
		"role_type": "jwt", "user_claim": "sub", "user_claim_json_pointer": false,
		"bound_audiences": []string{"urn:vault:human", "urn:vault:workload"}, "bound_subject": "", "bound_claims": nil,
		"groups_claim": "", "claim_mappings": nil, "oauth2_metadata": nil, "token_no_default_policy": true,
		"token_type": "service", "token_policies": []string{}, "token_policies_template_claims": false,
		"token_ttl": 5, "token_explicit_max_ttl": 5, "token_max_ttl": 0, "token_period": 0,
		"clock_skew_leeway": -1, "expiration_leeway": -1, "not_before_leeway": -1, "verbose_oidc_logging": false,
	}
	_, aliasName, _ := strings.Cut(subject, ":")
	embedded := map[string]any{"id": metadataFixtureAliasID, "canonical_id": metadataFixtureEntityID, "name": aliasName,
		"mount_accessor": profile.MountAccessor, "mount_path": "auth/iori-jwt/", "mount_type": "jwt", "local": false}
	replies[metadataFixtureEntity]["aliases"] = []map[string]any{embedded}
	alias := map[string]any{"namespace_id": namespaceID}
	for field, value := range embedded {
		alias[field] = value
	}
	replies[metadataFixtureAlias] = alias
	for _, path := range []string{metadataFixtureEntity, metadataFixtureGroup + metadataFixtureDirect, metadataFixtureGroup + metadataFixtureParent} {
		replies[path]["namespace_id"] = namespaceID
	}
	return VaultMetadataConfig{
		Endpoint: endpoint,
		RootCAs:  roots, Timeout: 3 * time.Second,
		InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest,
		SubjectEntityIDs: map[string]string{key.SubjectID: metadataFixtureEntityID}, OpenBao: profile,
	}, policy, replies
}
