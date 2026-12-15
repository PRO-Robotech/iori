// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	metadataFixtureConfigID = "b2f5c891-3a7d-4e12-9f8a-1c6d4e7b2a03"
	metadataFixtureEntityID = "fe2a8568-91cc-7580-40a4-6bed9a5867fa"
	metadataFixtureAliasID  = "35405f3c-884a-a3ff-4176-bac57f220811"
	metadataFixtureDirect   = "363926d8-dd8b-c9f0-21f8-7b248be80ce1"
	metadataFixtureParent   = "a3b04076-e7d9-251f-4a7d-8c4f0a7b59c6"
	metadataFixtureAgentID  = "1ade80ec-ba5c-8eed-91e2-b9dcd41d6fff"
	metadataFixtureProfile  = "/v1/sys/config/oauth-resource-server/kaname"
	metadataFixtureEntity   = "/v1/identity/entity/id/" + metadataFixtureEntityID
	metadataFixtureAlias    = "/v1/identity/entity-alias/id/" + metadataFixtureAliasID
	metadataFixtureAgent    = "/v1/agent-registry/registration/entity-id/" + metadataFixtureEntityID
	metadataFixtureGroup    = "/v1/identity/group/id/"
	metadataFixtureAccessor = "oauth-resource-server_nsA0_" + metadataFixtureConfigID
	metadataFixturePolicy   = `{"path":{"vault-kv/data/account/project/ien-11111111111111111/secret/ise-22222222222222222/1":{"capabilities":["read"]}}}`
)

func TestVaultMetadataReadsPinnedProfileAndIdentityClosure(t *testing.T) {
	key := metadataFixtureKey()
	replies := metadataFixtureReplies(PolicyName(key))
	client := newMetadataFixture(t, key, func(w http.ResponseWriter, r *http.Request) {
		reply, ok := replies[r.URL.Path]
		if !ok || r.Method != http.MethodGet {
			t.Errorf("unexpected Vault request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeMetadataFixture(w, reply)
	})
	if err := client.VerifyProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, found, err := client.ReadSubject(t.Context(), key.SubjectID)
	want := []string{"ancestor-policy", "direct-policy", PolicyName(key)}
	if err != nil || !found || got.EntityID != metadataFixtureEntityID || !slices.Equal(got.EffectivePolicies, want) {
		t.Fatalf("subject = %+v, %v, %v, want policies %v", got, found, err, want)
	}
}

func TestVaultMetadataRejectsUncertainProfileAndIdentity(t *testing.T) {
	key := metadataFixtureKey()
	for _, tc := range []struct {
		name, path, field string
		value             any
	}{
		{"wider audience", metadataFixtureProfile, "audiences", []string{"urn:vault:iori", "urn:neighbor"}},
		{"changed JWKS CA", metadataFixtureProfile, "jwks_ca_pem", "another-ca"},
		{"default ACL", metadataFixtureProfile, "no_default_policy", false},
		{"alternate sub claim", metadataFixtureProfile, "user_claim", "client_id"},
		{"changed profile ID", metadataFixtureProfile, "config_id", metadataFixtureAliasID},
		{"disabled entity", metadataFixtureEntity, "disabled", true},
		{"omitted memberships", metadataFixtureEntity, "inherited_group_ids", nil},
		{"wrong alias subject", metadataFixtureAlias, "external_id", "different"},
		{"wrong alias issuer", metadataFixtureAlias, "issuer", "https://other.example"},
		{"wrong alias canonical entity", metadataFixtureAlias, "canonical_id", metadataFixtureParent},
		{"OBO ceiling present", metadataFixtureAgent, "ceiling_policies", []string{"default"}},
		{"wrong agent entity", metadataFixtureAgent, "entity_id", metadataFixtureParent},
		{"unknown group ancestry", metadataFixtureGroup + metadataFixtureDirect, "parent_group_ids", []string{metadataFixtureAliasID}},
		{"different group namespace", metadataFixtureGroup + metadataFixtureParent, "namespace_id", "neighbor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := metadataFixtureReplies(PolicyName(key))
			if tc.value == nil {
				delete(replies[tc.path], tc.field)
			} else {
				replies[tc.path][tc.field] = tc.value
			}
			client := newMetadataFixture(t, key, func(w http.ResponseWriter, r *http.Request) {
				writeMetadataFixture(w, replies[r.URL.Path])
			})
			if tc.path == metadataFixtureProfile {
				if err := client.VerifyProfile(t.Context()); err == nil {
					t.Fatal("accepted profile drift")
				}
				return
			}
			if _, found, err := client.ReadSubject(t.Context(), key.SubjectID); err == nil || found {
				t.Fatalf("subject = %v, %v, want unavailable", found, err)
			}
		})
	}
}

func TestVaultMetadataChecksTheExactInstalledAudienceSet(t *testing.T) {
	key := metadataFixtureKey()
	for _, tc := range []struct {
		name      string
		audiences []string
		valid     bool
	}{
		{"equal reordered set", []string{"urn:vault:prod-job", "urn:vault:iori"}, true},
		{"missing workload audience", []string{"urn:vault:iori"}, false},
		{"unexpected audience", []string{"urn:vault:iori", "urn:vault:prod-job", "urn:vault:neighbor"}, false},
		{"duplicate audience", []string{"urn:vault:prod-job", "urn:vault:prod-job"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := metadataFixtureReplies(PolicyName(key))
			replies[metadataFixtureProfile]["audiences"] = tc.audiences
			client := newMetadataFixture(t, key, func(w http.ResponseWriter, r *http.Request) {
				writeMetadataFixture(w, replies[r.URL.Path])
			})
			client.profile.Audience = ""
			client.profile.Audiences = []string{"urn:vault:iori", "urn:vault:prod-job"}
			if err := client.VerifyProfile(t.Context()); (err == nil) != tc.valid {
				t.Fatalf("verify returned %v for %q", err, tc.audiences)
			}
		})
	}
}

func TestVaultMetadataNamedPolicyRoundTrip(t *testing.T) {
	key := metadataFixtureKey()
	name := PolicyName(key)
	path := "/v1/sys/policies/acl/" + name
	var mu sync.Mutex
	var stored string
	client := newMetadataFixture(t, key, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			t.Errorf("unexpected Vault request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if stored == "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"errors":[]}`)
				return
			}
			writeMetadataFixture(w, map[string]any{"name": name, "policy": stored})
		case http.MethodPost:
			var payload map[string]string
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&payload) != nil ||
				len(payload) != 1 || payload["policy"] != metadataFixturePolicy {
				t.Error("unexpected write payload")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stored = payload["policy"]
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			stored = ""
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Vault method %s", r.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	neighbor := key
	neighbor.SubjectID = "user:neighbor"
	if _, err := client.WritePolicy(t.Context(), NativePolicy{Name: PolicyName(neighbor)}, metadataFixturePolicy); err == nil {
		t.Fatal("accepted policy name for an unconfigured subject")
	}
	previous, err := client.ReadPolicy(t.Context(), name)
	if err != nil || previous != (NativePolicy{Name: name}) {
		t.Fatalf("read absent policy = %+v, %v", previous, err)
	}
	for _, raw := range []string{
		strings.Replace(metadataFixturePolicy, `"read"`, `"sudo"`, 1),
		strings.Replace(metadataFixturePolicy, `/1"`, `/*"`, 1),
		strings.Replace(metadataFixturePolicy, "vault-kv/", "other-kv/", 1),
	} {
		if _, err := client.WritePolicy(t.Context(), previous, raw); err == nil {
			t.Fatal("accepted a policy outside the exact projected ACL grammar")
		}
	}
	if _, err := client.WritePolicy(t.Context(), previous, metadataFixturePolicy); err != nil {
		t.Fatal(err)
	}
	if got, err := client.ReadPolicy(t.Context(), name); err != nil || got != (NativePolicy{Name: name, Found: true, Document: metadataFixturePolicy}) {
		t.Fatalf("read policy = %+v, %v", got, err)
	}
	if err := client.DeletePolicy(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	if got, err := client.ReadPolicy(t.Context(), name); err != nil || got != previous {
		t.Fatalf("read removed policy = %+v, %v", got, err)
	}
}

func TestVaultMetadataPolicyReadWireFailuresDoNotLookAbsent(t *testing.T) {
	key := metadataFixtureKey()
	name := PolicyName(key)
	for _, tc := range []struct {
		name, json string
		status     int
		found      bool
	}{
		{"raw drift preserved", fmt.Sprintf(`{"name":%q,"policy":"path drift"}`, name), http.StatusOK, true},
		{"broken absence", `{"errors":["unsupported path"]}`, http.StatusNotFound, false},
		{"unexpected 204", ``, http.StatusNoContent, false},
		{"ambiguous name", fmt.Sprintf(`{"data":{"name":%q,"name":"other","policy":"path drift"}}`, name), http.StatusOK, false},
		{"wrong name", `{"data":{"name":"wrong","policy":"path drift"}}`, http.StatusOK, false},
		{"redirect", ``, http.StatusTemporaryRedirect, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newMetadataFixture(t, key, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/sys/policies/acl/"+name {
					t.Errorf("unexpected redirect or path %q", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", "/untrusted")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.json)
			})
			policy, err := client.ReadPolicy(t.Context(), name)
			if tc.found {
				if err != nil || policy != (NativePolicy{Name: name, Found: true, Document: "path drift"}) {
					t.Fatalf("policy = %+v, %v", policy, err)
				}
			} else if err == nil || policy != (NativePolicy{}) {
				t.Fatalf("policy = %+v, %v, want unavailable", policy, err)
			}
		})
	}
}

func TestOpenBaoPolicyRequiresExactCASMetadata(t *testing.T) {
	key := metadataFixtureKey()
	name := PolicyName(key)
	for _, tc := range []struct {
		title, metadata, outer string
		want                   NativePolicy
	}{
		{title: "required CAS", metadata: `,"version":7,"cas_required":true`,
			want: NativePolicy{Name: name, Document: "policy", Found: true, Version: 7, CASRequired: true}},
		{title: "unlocked policy to adopt", metadata: `,"version":7,"cas_required":false`,
			want: NativePolicy{Name: name, Document: "policy", Found: true, Version: 7}},
		{title: "unversioned response"},
		{title: "missing CAS flag", metadata: `,"version":7`},
		{title: "incorrect CAS flag", metadata: `,"version":7,"cas_required":"true"`},
		{title: "missing version", metadata: `,"cas_required":true`},
		{title: "null version", metadata: `,"version":null,"cas_required":true`},
		{title: "legacy zero", metadata: `,"version":0,"cas_required":true`},
		{title: "negative version", metadata: `,"version":-1,"cas_required":true`},
		{title: "noninteger version", metadata: `,"version":7.1,"cas_required":true`},
		{title: "ambiguous version", metadata: `,"version":7,"cas_required":true`, outer: `,"version":7`},
		{title: "ambiguous flag", metadata: `,"version":7,"cas_required":true`, outer: `,"cas_required":true`},
	} {
		t.Run(tc.title, func(t *testing.T) {
			client := newMetadataFixture(t, key, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != vaultACLPolicyPath+name {
					t.Errorf("unexpected metadata request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"data":{"name":%q,"policy":"policy"%s}%s}`, name, tc.metadata, tc.outer)
			})
			client.openBao = &OpenBaoJWTProfile{}
			got, err := client.ReadPolicy(t.Context(), name)
			if got != tc.want || (err == nil) != tc.want.Found || (!tc.want.Found && !errors.Is(err, errVaultMetadataIO)) {
				t.Fatalf("policy = %+v, %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func metadataFixtureKey() ProjectionKey {
	return ProjectionKey{InstallationID: "fixture-installation", ProfileDigest: "sha256:" + strings.Repeat("f", 64), SubjectID: "user:alice"}
}

func newMetadataFixture(t *testing.T, key ProjectionKey, handle http.HandlerFunc) *VaultMetadataClient {
	t.Helper()
	const token, profileToken, namespace = "hvs.metadata-fixture", "hvs.profile-read-fixture", "iori/security"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantToken := token
		if r.URL.Path == metadataFixtureProfile {
			wantToken = profileToken
		}
		if r.Header.Get("X-Vault-Token") != wantToken || r.Header.Get("X-Vault-Namespace") != namespace ||
			r.Header.Get("X-Vault-Forward") != "active-node" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
			t.Error("request lacks the installed credential, namespace, or consistency headers")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handle(w, r)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := NewVaultMetadataClient(VaultMetadataConfig{
		Endpoint: vaultkv.Endpoint{Origin: server.URL, Namespace: namespace, KVMount: "vault-kv", AuthMode: vaultkv.AuthProtectedOAuth},
		RootCAs:  roots, Token: token, ProfileReadToken: profileToken, Timeout: 3 * time.Second,
		InstallationID: key.InstallationID, ProfileDigest: key.ProfileDigest,
		SubjectEntityIDs: map[string]string{key.SubjectID: metadataFixtureEntityID},
		Profile: VaultOAuthProfile{
			Name: "kaname", ConfigID: metadataFixtureConfigID, NamespaceID: "nsA0", Issuer: "https://iam.example",
			Audience: "urn:vault:iori", JWKSURI: "https://iam.example/jwks", SupportedAlgorithms: []string{"EdDSA", "RS256"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func writeMetadataFixture(w http.ResponseWriter, data map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "auth": nil, "wrap_info": nil, "warnings": nil})
}

func metadataFixtureReplies(policyName string) map[string]map[string]any {
	return map[string]map[string]any{
		metadataFixtureProfile: {
			"profile_name": "kaname", "config_id": metadataFixtureConfigID, "issuer_id": "https://iam.example",
			"mount_accessor": metadataFixtureAccessor, "audiences": []string{"urn:vault:iori"},
			"use_jwks": true, "jwks_uri": "https://iam.example/jwks", "supported_algorithms": []string{"RS256", "EdDSA"},
			"enabled": true, "no_default_policy": true, "optional_authorization_details": true, "local": false,
			"clock_skew_leeway": 0, "user_claim": "sub", "unique_id_claim": "jti", "actor_claim": "act.sub",
			"jwt_type": "access_token", "authorization_details_claim": "authorization_details",
		},
		metadataFixtureEntity: {
			"id": metadataFixtureEntityID, "namespace_id": "nsA0", "disabled": false, "policies": []string{policyName},
			"aliases":   []map[string]any{{"id": metadataFixtureAliasID, "canonical_id": metadataFixtureEntityID, "mount_accessor": metadataFixtureAccessor}},
			"group_ids": []string{metadataFixtureParent, metadataFixtureDirect}, "direct_group_ids": []string{metadataFixtureDirect},
			"inherited_group_ids": []string{metadataFixtureParent},
		},
		metadataFixtureAlias: {
			"id": metadataFixtureAliasID, "canonical_id": metadataFixtureEntityID, "namespace_id": "nsA0",
			"mount_accessor": metadataFixtureAccessor, "issuer": "https://iam.example", "external_id": "alice", "local": false,
			"name": "human readable alias",
		},
		metadataFixtureAgent: {
			"id": metadataFixtureAgentID, "entity_id": metadataFixtureEntityID, "display_name": "projection-alice",
			"no_default_ceiling_policy": true, "ceiling_policies": []string{}, "local": false, "optional_authorization_details": false,
		},
		metadataFixtureGroup + metadataFixtureDirect: {
			"id": metadataFixtureDirect, "namespace_id": "nsA0", "type": "internal", "policies": []string{"direct-policy"},
			"member_entity_ids": []string{metadataFixtureEntityID}, "parent_group_ids": []string{metadataFixtureParent},
		},
		metadataFixtureGroup + metadataFixtureParent: {
			"id": metadataFixtureParent, "namespace_id": "nsA0", "type": "internal", "policies": []string{"ancestor-policy"},
			"member_entity_ids": nil, "parent_group_ids": nil,
		},
	}
}
