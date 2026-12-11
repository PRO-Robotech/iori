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
			if tc.name == "exact generation" {
				if err != nil || result.Lease.Query != query || result.Lease.Generation != cfg.Generation ||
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
	const role, policy = "binding-role", "binding-policy"
	const rolePath, policyPath, mountPath = "auth/token/roles/" + role, "sys/policies/acl/" + policy, "sys/mounts/infra/binding"
	var requestCount atomic.Int32
	bindingPath := brokerTestPrefix + "/db-" + strings.Repeat("a", 64)
	tokens := map[string]string{rolePath: "hvs.fixture-metadata-role", policyPath: "hvs.fixture-metadata-policy", mountPath: "hvs.fixture-metadata-mount"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		path, inAPI := strings.CutPrefix(r.URL.Path, "/v1/")
		if !inAPI || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("X-Vault-Namespace") != "owner/fixture" ||
			r.Header.Get("X-Vault-No-Request-Forwarding") != "true" || tokens[path] == "" || r.Header.Get("X-Vault-Token") != tokens[path] {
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
			accessor := "binding-mount"
			if scenario == "mount accessor drift" {
				accessor = "changed-mount"
			}
			data = map[string]any{"accessor": accessor, "type": "kv", "options": map[string]string{"version": "2"},
				"config": map[string]any{"force_no_cache": false}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"request_id": brokerTestNativeID, "lease_id": "", "lease_duration": 0,
			"renewable": false, "data": data, "auth": nil, "wrap_info": nil})
	}))
	t.Cleanup(server.Close)
	broker, order, binding := brokerConfig(server)
	scope := broker.AuditClock.Source
	digest := domainDigest("fixture", nil)
	query := OpenBaoBindingIssuanceQuery{Source: scope, Claim: OpenBaoBindingClaim{Target: OpenBaoBindingTarget{Vault: broker.Vault, Binding: binding},
		Request: dborderowner.EffectRequest{RequestID: brokerTestUID(36), Intent: dborderowner.EffectIntent{Order: order,
			Operation: dborderowner.CreateBinding, ProviderPlanDigest: digest, TargetDigest: digest, PlanDigest: digest, BindingPayloadDigest: digest,
			Principal: broker.Identity.Principal, PrincipalUID: broker.Identity.UID}}}}
	seed := sha256.Sum256([]byte("fixture generation signer"))
	key := ed25519.NewKeyFromSeed(seed[:])
	const generation = "00000000-0000-4000-8000-000000000087"
	serverKey := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	if scenario == "untrusted server key" {
		serverKey[0] ^= 1
	}
	cfg := OpenBaoBindingEnrollmentReaderConfig{Scope: broker.Scope, Audit: scope, VaultPathPrefix: broker.VaultPathPrefix,
		Generation: generation, RootCAs: broker.RootCAs, ServerSPKISHA256: serverKey, LeasePublicKey: key.Public().(ed25519.PublicKey),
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
			token := tokens[path]
			if scenario == "credential reused" {
				token = tokens[rolePath]
			}
			return OpenBaoBindingNativeRequestCredential{Path: path, Namespace: broker.Vault.Namespace, Token: token, ExpiresAt: time.Now().Add(time.Second)}, nil
		},
	}
	return cfg, query, &requestCount
}
