// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestOpenBaoFoundationPlan(t *testing.T) {
	if _, err := foundationPlan("", fullKindPKIProfile); err == nil {
		t.Fatal("missing Kubernetes CA accepted")
	}
	_, anchors := kindPKIFixture(t)
	plan, err := foundationPlan(anchors["root.crt"], fullKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 20 {
		t.Fatalf("got %d foundation requests, want 20", len(plan))
	}
	checkFoundationRole(t, plan[18:20], "iori-d5-lease-signer", "prt-iori", "iori-openbao-binding-lease", map[string]string{
		"platform-secrets/data/prt-iori/d5-lease-signing-seed/v1": `"read"`,
	})

	checkFoundationRequest(t, plan[0], "sys/auth/k8s-kind", `{"type":"kubernetes"}`)
	checkFoundationRequest(t, plan[1], "auth/k8s-kind/config",
		fmt.Sprintf(`{"kubernetes_host":"https://kubernetes.default.svc:443","kubernetes_ca_cert":%q,"disable_local_ca_jwt":false}`, anchors["root.crt"]))
	checkFoundationRequest(t, plan[2], "sys/mounts/platform-secrets", `{"type":"kv","options":{"version":"2"}}`)
	checkFoundationRequest(t, plan[3], "platform-secrets/config", `{"cas_required":true}`)

	checkFoundationPolicy(t, plan[4], "iori-reader", map[string]string{
		"platform-secrets/data/prt-iori/preconditions/v1":                      `"read"`,
		"platform-secrets/data/prt-iori/cursors/v1":                            `"read"`,
		"platform-secrets/data/prt-iori/vault-digests/v1":                      `"read"`,
		"platform-secrets/data/prt-iori/cli-session/v1":                        `"read"`,
		"platform-secrets/data/prt-iori/vault-route-body/v1":                   `"read"`,
		"platform-secrets/data/prt-iori/cli-oauth/primary/v1/credentials":      `"read"`,
		"platform-secrets/data/prt-iori/cli-oauth/registration/v1/credentials": `"read"`,
		"platform-secrets/data/prt-iori/cli-oauth/vault/v1/credentials":        `"read"`,
	})
	checkFoundationPolicy(t, plan[5], "envoy-reader", map[string]string{"platform-secrets/data/prt-envoy/envoy-oidc/v1": `"read"`})
	checkFoundationRole(t, plan[6:8], "openbao-platform-key-writer", "prt-openbao", "openbao-platform-controller", map[string]string{
		"platform-secrets/data/prt-iori/preconditions/v1":              `"create"`,
		"platform-secrets/data/prt-iori/cursors/v1":                    `"create"`,
		"platform-secrets/data/prt-iori/vault-digests/v1":              `"create"`,
		"platform-secrets/data/prt-iori/cli-session/v1":                `"create"`,
		"platform-secrets/data/prt-iori/vault-route-body/v1":           `"create"`,
		"platform-secrets/data/prt-kaname/jwks-encryption/v1":          `"create"`,
		"platform-secrets/data/prt-kaname/second-factor-encryption/v1": `"create"`,
		"platform-secrets/data/prt-kaname/mail-codes/v1":               `"create"`,
		"platform-secrets/data/prt-envoy/envoy-oidc/v1":                `"create"`,
	})
	checkFoundationRole(t, plan[8:10], "iori-proxy-reader", "prt-iori", "iori-proxy", map[string]string{
		"platform-secrets/data/prt-iori/vault-route-body/v1": `"read"`,
	})
	oauth := make(map[string]string)
	for _, purpose := range []string{"primary", "registration", "vault"} {
		for _, record := range []string{"claim", "credentials"} {
			path := "prt-iori/cli-oauth/" + purpose + "/v1/" + record
			capabilities := `"create", "read"`
			if record == "credentials" {
				capabilities = `"create"`
			}
			oauth["platform-secrets/data/"+path] = capabilities
			oauth["platform-secrets/metadata/"+path] = `"read"`
		}
	}
	checkFoundationRole(t, plan[10:12], "openbao-platform-oauth", "prt-openbao", "openbao-platform-controller", oauth)
	checkFoundationRole(t, plan[12:14], "kaname-signing", "prt-kaname", "kaname", map[string]string{
		"platform-secrets/data/prt-kaname/jwks-encryption/v1":          `"read"`,
		"platform-secrets/data/prt-kaname/second-factor-encryption/v1": `"read"`,
		"platform-secrets/data/prt-kaname/mail-codes/v1":               `"read"`,
		"platform-secrets/data/prt-kaname/signing/+":                   `"create", "read"`,
		"platform-secrets/data/prt-kaname/totp/+":                      `"create", "read"`,
		"platform-secrets/metadata/prt-kaname/totp/+":                  `"read"`,
		"platform-secrets/destroy/prt-kaname/totp/+":                   `"update"`,
		"platform-secrets/data/prt-kaname/operation-keys/+":            `"create", "read"`,
		"platform-secrets/metadata/prt-kaname/operation-keys/+":        `"read"`,
		"platform-secrets/destroy/prt-kaname/operation-keys/+":         `"update"`,
	})
	checkFoundationRoleWriterPolicy(t, plan[14], plan[15])
	checkFoundationRole(t, plan[16:18], "openbao-platform-controller", "prt-openbao", "openbao-platform-controller", map[string]string{
		"auth/k8s-kind/role/openbao-platform-key-writer":                   `"read"`,
		"platform-secrets/metadata/prt-iori/preconditions/v1":              `"read"`,
		"platform-secrets/metadata/prt-iori/cursors/v1":                    `"read"`,
		"platform-secrets/metadata/prt-iori/vault-digests/v1":              `"read"`,
		"platform-secrets/metadata/prt-iori/cli-session/v1":                `"read"`,
		"platform-secrets/metadata/prt-iori/vault-route-body/v1":           `"read"`,
		"platform-secrets/metadata/prt-kaname/jwks-encryption/v1":          `"read"`,
		"platform-secrets/metadata/prt-kaname/second-factor-encryption/v1": `"read"`,
		"platform-secrets/metadata/prt-kaname/mail-codes/v1":               `"read"`,
		"platform-secrets/metadata/prt-envoy/envoy-oidc/v1":                `"read"`,
		"platform-secrets/metadata/prt-iori/d5-lease-signing-seed/v1":      `"read"`,
		"platform-secrets/metadata/prt-iori/d5-lease-signing-public/v1":    `"read"`,
		"platform-secrets/data/prt-iori/d5-lease-signing-public/v1":        `"read"`,
		"auth/k8s-kind/role/kaname-signing":                                `"read"`,
		"auth/k8s-kind/role/openbao-platform-oauth":                        `"read"`,
		"auth/k8s-kind/role/openbao-platform-authorization":                `"read"`,
		"platform-secrets/config":                                          `"read"`,
		"auth/k8s-kind/role/iori-reader":                                   `"read"`,
		"auth/k8s-kind/role/envoy-reader":                                  `"read"`,
		"auth/k8s-kind/role/iori-proxy-reader":                             `"read"`,
		"auth/k8s-kind/role/bao-cnpg-webhook":                              `"read"`,
		"auth/k8s-kind/role/bao-kyverno-admission":                         `"read"`,
		"auth/k8s-kind/role/bao-kyverno-cleanup":                           `"read"`,
		"auth/k8s-kind/role/bao-victoria-logs-server":                      `"read"`,
		"auth/k8s-kind/role/bao-victoria-metrics-server":                   `"read"`,
		"auth/k8s-kind/role/bao-victoria-webhook":                          `"read"`,
		"auth/k8s-kind/role/bao-kaname-server":                             `"read"`,
		"auth/k8s-kind/role/bao-kaname-internal":                           `"read"`,
		"auth/k8s-kind/role/bao-iori-gateway-to-kaname-login-client":       `"read"`,
		"auth/k8s-kind/role/bao-managed-https-issuer-client":               `"read"`,
		"auth/k8s-kind/role/bao-openbao-server":                            `"read"`,
		"auth/k8s-kind/role/bao-kaname-bootstrap-signer":                   `"read"`,
		"auth/k8s-kind/role/bao-kaname-environment-withdrawal-receipt":     `"read"`,
		"auth/k8s-kind/role/bao-kaname-client":                             `"read"`,
		"auth/k8s-kind/role/bao-kaname-mailbox":                            `"read"`,
		"auth/k8s-kind/role/bao-kaname-registration-reader":                `"read"`,
		"auth/k8s-kind/role/bao-iori-api-to-kaname-client":                 `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-kaname-client":               `"read"`,
		"auth/k8s-kind/role/bao-iori-gateway-to-kaname-client":             `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-server":                    `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-replication":               `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-migrator":                  `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-runtime":                   `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-role-writer":               `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-server":                      `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-replication":                 `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-migrate":                     `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-api":                         `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-postgres-client":             `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-vault-projection-proof":      `"read"`,
		"auth/k8s-kind/role/bao-iori-controller-to-postgres-client":        `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-wal-observer":                `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-wal-genesis-consumer":        `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-reader":             `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-lease":              `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-lease-manager":      `"read"`,
		"auth/k8s-kind/role/bao-zot-server":                                `"read"`,
		"auth/k8s-kind/role/bao-launch-publisher":                          `"read"`,
		"auth/k8s-kind/role/bao-application-publisher":                     `"read"`,
		"auth/k8s-kind/role/bao-application-publisher-client":              `"read"`,
		"auth/k8s-kind/role/bao-envoy-gateway":                             `"read"`,
		"auth/k8s-kind/role/bao-envoy":                                     `"read"`,
		"auth/k8s-kind/role/bao-envoy-rate-limit":                          `"read"`,
		"auth/k8s-kind/role/bao-public-gateway":                            `"read"`,
		"auth/k8s-kind/role/bao-api-route-proof":                           `"read"`,
		"auth/k8s-kind/role/bao-iori-environment-withdrawal-permit":        `"read"`,
		"auth/k8s-kind/role/bao-vault-projection-proof-signing":            `"read"`,
		"auth/k8s-kind/role/bao-delivery-proof":                            `"read"`,
		"auth/k8s-kind/role/bao-workload-owner":                            `"read"`,
		"auth/k8s-kind/role/bao-iori-oauth-mint":                           `"read"`,
		"auth/k8s-kind/role/bao-iori-api-server":                           `"read"`,
		"auth/k8s-kind/role/bao-iori-gateway-server":                       `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-server":                         `"read"`,
		"auth/k8s-kind/role/bao-native-admission":                          `"read"`,
		"auth/k8s-kind/role/bao-iori-api-to-proxy-client":                  `"read"`,
		"auth/k8s-kind/role/bao-d5-lease-server":                           `"read"`,

		"auth/k8s-kind/role/bao-iori-proxy-to-database-metadata-client":      `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-database-target-client":        `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-kaname-registration-client":    `"read"`,
		"auth/k8s-kind/role/bao-iori-controller-database-provider-server":    `"read"`,
		"auth/k8s-kind/role/bao-iori-controller-openbao-audit-client":        `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-database-binding-lease-client": `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-database-data-lease-client":    `"read"`,

		"auth/k8s-kind/role/bao-d5-signer-wal":                   `"read"`,
		"auth/k8s-kind/role/bao-d5-reference-kaname":             `"read"`,
		"auth/k8s-kind/role/bao-controller":                      `"read"`,
		"auth/k8s-kind/role/bao-controller-owner-control":        `"read"`,
		"auth/k8s-kind/role/bao-controller-plan-owner":           `"read"`,
		"auth/k8s-kind/role/bao-iori-controller-to-proxy-client": `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-internal-client":      `"read"`,
		"auth/k8s-kind/role/bao-iori-proxy-to-api-client":        `"read"`,

		"auth/k8s-kind/role/bao-iori-postgres-db-order-qualification":                 `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-qualification-directory":       `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-proxy-qualification":           `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-proxy-qualification-directory": `"read"`,
		"auth/k8s-kind/role/bao-iori-controller-cnpg-audit-reader-client":             `"read"`,

		"auth/k8s-kind/role/bao-openbao-platform-to-kaname-postgres-client": `"read"`,
	})
}

func TestOpenBaoGatewayBrowserFoundation(t *testing.T) {
	const (
		name     = "iori-gateway-browser-reader"
		kv       = "platform-secrets/"
		session  = "prt-iori/gateway-browser-session/v1"
		oauth    = "prt-iori/cli-oauth/browser/v1/"
		policies = "sys/policies/acl/"
	)
	_, anchors := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	plan := func(origin string) map[string]baoRequest {
		t.Helper()
		t.Setenv(cliportal.BrowserOriginEnv, origin)
		requests, err := foundationPlan(anchors["root.crt"], unifiedKindPKIProfile)
		if err != nil {
			t.Fatal(err)
		}
		byPath := make(map[string]baoRequest, len(requests))
		for _, request := range requests {
			if _, seen := byPath[request.Path]; seen {
				t.Fatalf("duplicate foundation request for %s", request.Path)
			}
			byPath[request.Path] = request
		}
		return byPath
	}
	audit := func() []baoAuditRole { return baoFoundationAuditRoles(unifiedKindPKIProfile, false) }

	baseline := plan("")
	baselineAudit := audit()
	for _, origin := range []string{"true", cliportal.KindBrowserOrigin + "/", "https://other.prt-iori.svc.cluster.local"} {
		if got := plan(origin); !reflect.DeepEqual(got, baseline) || !slices.Equal(audit(), baselineAudit) {
			t.Fatalf("unexpected origin %q changed the foundation", origin)
		}
	}
	enabled := plan(cliportal.KindBrowserOrigin)
	browserRolePath := "auth/k8s-kind/role/" + name
	checkFoundationRole(t, []baoRequest{enabled[policies+name], enabled[browserRolePath]}, name, "prt-iori", "kacho-iori-gateway",
		map[string]string{kv + "data/" + session: foundationRead, kv + "data/" + oauth + "credentials": foundationRead})
	if len(enabled) != len(baseline)+2 {
		t.Errorf("enabled foundation has %d requests, expected %d", len(enabled), len(baseline)+2)
	}
	addedGrants := map[string]map[string]string{
		policies + "openbao-platform-controller": {
			browserRolePath:            foundationRead,
			kv + "metadata/" + session: foundationRead,
		},
		policies + "openbao-platform-key-writer": {
			kv + "data/" + session: foundationCreate,
		},
		policies + "openbao-platform-oauth": {
			kv + "data/" + oauth + "claim":           foundationCreateRead,
			kv + "metadata/" + oauth + "claim":       foundationRead,
			kv + "data/" + oauth + "credentials":     foundationCreate,
			kv + "metadata/" + oauth + "credentials": foundationRead,
		},
	}
	for path, original := range baseline {
		got := enabled[path]
		if additions, ok := addedGrants[path]; ok {
			expected := readFoundationPolicy(t, original)
			maps.Copy(expected, additions)
			checkFoundationPolicy(t, got, strings.TrimPrefix(path, policies), expected)
		} else if !reflect.DeepEqual(got, original) {
			t.Errorf("enabling the browser changed existing request %s", path)
		}
	}
	wantAudit := baoAuditRole{
		role:     FoundationRole{Name: name, Namespace: "prt-iori", ServiceAccount: "kacho-iori-gateway"},
		audience: "iori://kind/" + name,
		ttl:      FoundationTokenTTLSeconds,
	}
	gotAudit := audit()
	if slices.Contains(baselineAudit, wantAudit) || !slices.Contains(gotAudit, wantAudit) ||
		!slices.Equal(slices.DeleteFunc(gotAudit, func(row baoAuditRole) bool { return row == wantAudit }), baselineAudit) {
		t.Fatal("enabling the browser must add exactly its fixed reader to the foundation audit")
	}
}

func TestIoriBaseFoundationOmitsDeferredGrants(t *testing.T) {
	_, anchors := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	base, err := foundationPlan(anchors["root.crt"], unifiedKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	full, err := foundationPlan(anchors["root.crt"], fullKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	const auditor = "sys/policies/acl/openbao-platform-controller"
	if len(base) != 18 || len(full) != len(base)+2 {
		t.Fatalf("unexpected foundation request counts for base and full: %d and %d", len(base), len(full))
	}
	for i, request := range base {
		expected := full[i]
		if request.Path != auditor {
			if !reflect.DeepEqual(request, expected) {
				t.Errorf("base modified or added an unexpected foundation request for %s", request.Path)
			}
			continue
		}
		var policy map[string]string
		if err := json.Unmarshal(expected.Data, &policy); err != nil {
			t.Fatal(err)
		}
		for _, role := range kindFullOnlyTestRoles {
			line := fmt.Sprintf("path %q { capabilities = [\"read\"] }\n", "auth/k8s-kind/role/bao-"+role)
			if !strings.Contains(policy["policy"], line) {
				t.Fatalf("full auditor cannot read role %s", role)
			}
			policy["policy"] = strings.Replace(policy["policy"], line, "", 1)
		}
		for _, path := range []string{"metadata/prt-iori/d5-lease-signing-seed/v1", "metadata/prt-iori/d5-lease-signing-public/v1", "data/prt-iori/d5-lease-signing-public/v1"} {
			line := fmt.Sprintf("path %q { capabilities = [\"read\"] }\n", "platform-secrets/"+path)
			policy["policy"] = strings.Replace(policy["policy"], line, "", 1)
		}
		payload, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		checkFoundationRequest(t, request, auditor, string(payload))
	}
}

func checkFoundationRequest(t *testing.T, request baoRequest, path, payload string) {
	t.Helper()
	if request.Path != path {
		t.Fatalf("got request path %q, want %q", request.Path, path)
	}

	var got, want map[string]any
	if err := json.Unmarshal(request.Data, &got); err != nil {
		t.Fatalf("decode %s payload: %v", path, err)
	}
	if err := json.Unmarshal([]byte(payload), &want); err != nil {
		t.Fatalf("decode expected %s payload: %v", path, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %s payload %s, want %s", path, request.Data, payload)
	}
}

var foundationTestACLRule = regexp.MustCompile(`^path "([a-z0-9/-]+(?:/\+)?)" \{ capabilities = \[("read"|"create"|"create", "read"|"update")\] \}$`)

func checkFoundationRole(t *testing.T, requests []baoRequest, name, namespace, serviceAccount string, allowed map[string]string) {
	t.Helper()
	checkFoundationPolicy(t, requests[0], name, allowed)
	checkFoundationRoleConfig(t, requests[1], name, namespace, serviceAccount)
}

func checkFoundationPolicy(t *testing.T, request baoRequest, name string, allowed map[string]string) {
	t.Helper()
	policyPath := "sys/policies/acl/" + name
	if request.Path != policyPath {
		t.Fatalf("got policy path %q, want %q", request.Path, policyPath)
	}
	if rules := readFoundationPolicy(t, request); !maps.Equal(rules, allowed) {
		t.Errorf("got %s ACL %v, want %v", policyPath, rules, allowed)
	}
}

func readFoundationPolicy(t *testing.T, request baoRequest) map[string]string {
	t.Helper()
	var payload map[string]string
	if err := json.Unmarshal(request.Data, &payload); err != nil || len(payload) != 1 || payload["policy"] == "" {
		t.Fatalf("invalid %s payload: %s", request.Path, request.Data)
	}

	rules := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(payload["policy"], "\n"), "\n") {
		match := foundationTestACLRule.FindStringSubmatch(line)
		if len(match) != 3 {
			t.Fatalf("unexpected %s ACL rule %q", request.Path, line)
		}
		path, capabilities := match[1], match[2]
		if _, exists := rules[path]; exists {
			t.Fatalf("duplicate %s ACL path %s", request.Path, path)
		}
		rules[path] = capabilities
	}
	return rules
}

func checkFoundationRoleConfig(t *testing.T, request baoRequest, name, namespace, serviceAccount string) {
	t.Helper()
	checkFoundationRequest(t, request, "auth/k8s-kind/role/"+name, fmt.Sprintf(`{
		"bound_service_account_names":[%q],
		"bound_service_account_namespaces":[%q],
		"audience":%q,
		"alias_name_source":"serviceaccount_uid",
		"token_policies":[%q],
		"token_no_default_policy":true,
		"token_ttl":300,
		"token_max_ttl":300,
		"token_type":"batch"
	}`, serviceAccount, namespace, "iori://kind/"+name, name))
}

func checkFoundationRoleWriterPolicy(t *testing.T, request, role baoRequest) {
	t.Helper()
	const writer = "openbao-platform-role-writer"
	checkFoundationRoleConfig(t, role, writer, "prt-openbao", "openbao-platform-controller")
	if request.Path != "sys/policies/acl/"+writer {
		t.Fatalf("unexpected role writer policy path %s", request.Path)
	}
	var payload map[string]string
	var policy struct {
		Path map[string]struct {
			Capabilities []string            `json:"capabilities"`
			Required     []string            `json:"required_parameters"`
			Allowed      map[string][]string `json:"allowed_parameters"`
		} `json:"path"`
	}
	if json.Unmarshal(request.Data, &payload) != nil || len(payload) != 1 ||
		json.Unmarshal([]byte(payload["policy"]), &policy) != nil || len(policy.Path) != 2 {
		t.Fatal("unexpected role writer policy")
	}
	for _, row := range []struct{ name, namespace, account string }{
		{"iori-reader", "prt-iori", "iori-api"},
		{"envoy-reader", "prt-envoy", "envoy-gateway"},
	} {
		path := policy.Path["auth/k8s-kind/role/"+row.name]
		want := map[string][]string{
			"alias_name_source":                {"serviceaccount_uid"},
			"audience":                         {"iori://kind/" + row.name},
			"bound_service_account_names":      {row.account},
			"bound_service_account_namespaces": {row.namespace},
			"token_max_ttl":                    {"300s"},
			"token_no_default_policy":          {"true"},
			"token_policies":                   {row.name},
			"token_ttl":                        {"300s"},
			"token_type":                       {"batch"},
		}
		if !reflect.DeepEqual(path.Capabilities, []string{"create"}) ||
			!reflect.DeepEqual(path.Allowed, want) || !slices.Equal(path.Required, slices.Sorted(maps.Keys(want))) {
			t.Errorf("role writer policy does not pin the create request for %s: %+v", row.name, path)
		}
	}
}

func TestOpenBaoFoundationRejectsUnknownAndForeignCatalogKeys(t *testing.T) {
	for _, key := range []platformsecrets.Key{"prt-iori/*", platformsecrets.KanameJWKSEncryption} {
		role := FoundationProxyReader().Role
		if rules, err := foundationSecretRules(role, []platformsecrets.Key{key}); err == nil || rules != nil {
			t.Errorf("role %q accepted unallowed key %q with rules %v", role.Name, key, rules)
		}
	}
}
