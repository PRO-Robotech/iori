// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoBindingEnrollmentReadsInstalledRolePolicyAndMount(t *testing.T) {
	for _, tc := range []struct {
		name     string
		requests int32
	}{
		{"exact generation", 3},
		{"invalid signature", 0},
		{"stale lease", 0},
		{"foreign generation", 0},
		{"other claim", 0},
		{"untrusted server key", 0},
		{"role allows aliases", 1},
		{"credential reused", 1},
		{"ACL grants update", 2},
		{"mount accessor drift", 3},
		{"scoped exact generation", 5},
		{"scoped foreign role", 0},
		{"scoped wrong parent", 0},
		{"scoped foreign native generation", 1},
		{"scoped foreign namespace ID", 1},
		{"scoped locked namespace", 1},
		{"scoped mount accessor drift", 4},
		{"scoped replaced during reads", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, query, requests := enrollmentFixture(t, tc.name)
			reader, err := NewOpenBaoBindingEnrollmentReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := reader.ReadRolePolicyMount(t.Context(), query)
			if requests.Load() != tc.requests {
				t.Fatalf("metadata GET count = %d, want %d", requests.Load(), tc.requests)
			}
			if tc.name == "exact generation" || tc.name == "scoped exact generation" {
				var pin databaseidentity.OpenBaoEnrollment
				if cfg.EnvironmentScoped {
					pin = openBaoScopedEnrollment(query.Source, cfg.Generation)
				}
				if err != nil || result.Lease.Query != query || result.Lease.Generation != cfg.Generation ||
					result.Enrollment != pin ||
					result.Lease.ServerSPKISHA256 != cfg.ServerSPKISHA256 || result.MeasuredAt.Before(result.Lease.IssuedAt) ||
					!result.MeasuredAt.Before(result.Lease.ValidUntil) {
					t.Fatalf("exact native enrollment could not be read: %v", err)
				}
			} else if !errors.Is(err, dborderowner.ErrUnavailable) || result != (OpenBaoBindingEnrollmentReadback{}) {
				t.Fatalf("unqualified enrollment was returned: %v", err)
			}
		})
	}
}

func TestOpenBaoBindingEnrollmentACLRequiresOneLiteralCreate(t *testing.T) {
	const path = "infra/binding/data/account/enrolled/db-fixture"
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{`path "` + path + `" { capabilities = ["create"] }`, true},
		{`{"path":{"` + path + `":{"capabilities":["create"]}}}`, true},
		{`path "` + path + `*" { capabilities = ["create"] }`, false},
		{`path "` + path + `" { capabilities = ["create", "update"] }`, false},
		{`path "` + path + `" { capabilities = ["create"] } path "+" { capabilities = ["read"] }`, false},
		{`{"path":{"` + path + `":{"capabilities":["update"],"capabilities":["create"]}}}`, false},
	} {
		if exactOpenBaoEnrollmentACL(tc.input, path) != tc.want {
			t.Errorf("unexpected ACL decision for approved fixture case %q", tc.input)
		}
	}
}

func enrollmentFixture(t *testing.T, scenario string) (OpenBaoBindingEnrollmentReaderConfig, OpenBaoBindingIssuanceQuery, *atomic.Int32) {
	t.Helper()
	const mountPath, generation = "sys/mounts/infra/binding", "00000000-0000-4000-8000-000000000087"
	scoped := strings.HasPrefix(scenario, "scoped ")
	var namespacePath, namespace, namespaceID, mountAccessor string
	var role, policy, rolePath, policyPath string
	var requestCount atomic.Int32
	var namespaceCredentials atomic.Int32
	var namespaceReads atomic.Int32
	bindingPath := brokerTestPrefix + "/db-" + strings.Repeat("a", 64)
	tokens := make(map[string]string, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		path, inAPI := strings.CutPrefix(r.URL.Path, "/v1/")
		wantNamespace, token := namespace, tokens[path]
		var namespaceRead int32
		if scoped && path == namespacePath {
			namespaceRead = namespaceReads.Add(1)
			wantNamespace, token = databaseidentity.OpenBaoParentNamespace, "hvs.fixture-namespace-"+strconv.Itoa(int(namespaceRead))
		}
		if !inAPI || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("X-Vault-Namespace") != wantNamespace ||
			r.Header.Get("X-Vault-No-Request-Forwarding") != "true" || token == "" || r.Header.Get("X-Vault-Token") != token {
			t.Error("metadata request left its enrolled route")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var data map[string]any
		switch path {
		case rolePath:
			data = map[string]any{"name": role, "allowed_policies": []string{policy}, "disallowed_policies": []string{"default"},
				"period": 0, "token_period": 0, "explicit_max_ttl": 0, "token_explicit_max_ttl": 0,
				"orphan": true, "path_suffix": "", "renewable": false, "token_type": "service", "token_no_default_policy": true, "token_num_uses": 1}
			if scenario == "role allows aliases" {
				data["allowed_entity_aliases"] = []string{"*"}
			}
		case policyPath:
			capability := `"create"`
			if scenario == "ACL grants update" {
				capability += `, "update"`
			}
			data = map[string]any{"name": policy, "policy": "path " + strconv.Quote(bindingPath) + " { capabilities = [" + capability + "] }",
				"version": 1, "cas_required": false, "allow_wildcards_in_identity_templates": false, "allow_slashes_in_identity_templates": false}
		case mountPath:
			accessor := mountAccessor
			if strings.HasSuffix(scenario, "mount accessor drift") {
				accessor = "changed-mount"
			}
			data = map[string]any{"accessor": accessor, "type": "kv", "options": map[string]string{"version": "2"},
				"local": false, "config": map[string]any{"force_no_cache": false}}
		case namespacePath:
			id, liveGeneration := namespaceID, generation
			if scenario == "scoped foreign native generation" {
				liveGeneration = brokerTestUID(92)
			}
			if scenario == "scoped foreign namespace ID" || (scenario == "scoped replaced during reads" && namespaceRead == 2) {
				id = "replaced-namespace"
			}
			data = map[string]any{"id": id, "path": namespace + "/", "locked": scenario == "scoped locked namespace", "tainted": false,
				"custom_metadata": map[string]string{"iori_database_generation": liveGeneration}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"request_id": brokerTestNativeID, "lease_id": "", "lease_duration": 0,
			"renewable": false, "data": data, "auth": nil, "wrap_info": nil})
	}))
	t.Cleanup(server.Close)
	broker, order, binding := brokerConfig(server)
	scope := broker.AuditClock.Source
	role, policy = "binding-role", "binding-policy"
	if scoped {
		names, err := DatabaseEnrollmentNames(broker.Scope, generation)
		if err != nil {
			t.Fatal(err)
		}
		name, err := names.OrderName(binding.SourceID)
		if err != nil {
			t.Fatal(err)
		}
		broker.Vault.Namespace, scope.Vault.Namespace, scope.MountAccessor = names.Namespace, names.Namespace, "kv_binding_mount"
		namespacePath = openBaoDatabaseNamespacePath(names.Namespace)
		role, policy = name, name
	}
	namespace, namespaceID, mountAccessor = scope.Vault.Namespace, scope.NamespaceID, scope.MountAccessor
	rolePath, policyPath = "auth/token/roles/"+role, "sys/policies/acl/"+policy
	tokens[rolePath], tokens[policyPath], tokens[mountPath] = "hvs.fixture-metadata-role", "hvs.fixture-metadata-policy", "hvs.fixture-metadata-mount"
	digest := domainDigest("fixture", nil)
	query := OpenBaoBindingIssuanceQuery{Source: scope, Claim: OpenBaoBindingClaim{Target: OpenBaoBindingTarget{Vault: broker.Vault, Binding: binding},
		Request: dborderowner.EffectRequest{RequestID: brokerTestUID(36), Intent: dborderowner.EffectIntent{Order: order,
			Operation: dborderowner.CreateBinding, ProviderPlanDigest: digest, TargetDigest: digest, PlanDigest: digest, BindingPayloadDigest: digest,
			Principal: broker.Identity.Principal, PrincipalUID: broker.Identity.UID}}}}
	seed := sha256.Sum256([]byte("fixture generation signer"))
	key := ed25519.NewKeyFromSeed(seed[:])
	serverKey := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	if scenario == "untrusted server key" {
		serverKey[0] ^= 1
	}
	cfg := OpenBaoBindingEnrollmentReaderConfig{Scope: broker.Scope, Audit: scope, VaultPathPrefix: broker.VaultPathPrefix,
		Generation: generation, EnvironmentScoped: scoped, RootCAs: broker.RootCAs, ServerSPKISHA256: serverKey, LeasePublicKey: key.Public().(ed25519.PublicKey),
		Timeout: broker.Timeout, ExpectedBinding: broker.ExpectedBinding,
		ReadLease: func(_ context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingEnrollmentLease, []byte, error) {
			now := time.Now()
			lease := OpenBaoBindingEnrollmentLease{Query: query, Generation: generation, ServerSPKISHA256: serverKey,
				Role: role, Policy: policy, IssuedAt: now, ValidUntil: now.Add(10 * time.Second)}
			switch scenario {
			case "stale lease":
				lease.IssuedAt = now.Add(-time.Second)
			case "foreign generation":
				lease.Generation = brokerTestUID(92)
			case "other claim":
				lease.Query.Claim.Request.RequestID = brokerTestUID(93)
			case "scoped foreign role":
				lease.Role = "foreign-role"
			}
			body, err := OpenBaoBindingEnrollmentLeaseProofBody(lease)
			if err != nil {
				return lease, nil, err
			}
			signature := ed25519.Sign(key, body)
			if scenario == "invalid signature" {
				signature[0] ^= 1
			}
			return lease, signature, nil
		},
		ReadCredential: func(_ context.Context, _ OpenBaoBindingEnrollmentLease, path string) (OpenBaoBindingNativeRequestCredential, error) {
			token, ns := tokens[path], namespace
			if scenario == "credential reused" {
				token = tokens[rolePath]
			}
			if scoped && path == namespacePath {
				token, ns = "hvs.fixture-namespace-"+strconv.Itoa(int(namespaceCredentials.Add(1))), databaseidentity.OpenBaoParentNamespace
				if scenario == "scoped wrong parent" {
					ns = namespace
				}
			}
			return OpenBaoBindingNativeRequestCredential{Path: path, Namespace: ns, Token: token, ExpiresAt: time.Now().Add(time.Second)}, nil
		},
	}
	return cfg, query, &requestCount
}
