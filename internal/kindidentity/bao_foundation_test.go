// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestOpenBaoFoundationPlan(t *testing.T) {
	if _, err := foundationPlan(""); err == nil {
		t.Fatal("missing Kubernetes CA accepted")
	}
	_, anchors := kindPKIFixture(t)
	plan, err := foundationPlan(anchors["root.crt"])
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 22 {
		t.Fatalf("got %d foundation requests, want 22", len(plan))
	}

	checkFoundationRequest(t, plan[0], "sys/auth/k8s-kind", `{"type":"kubernetes"}`)
	checkFoundationRequest(t, plan[1], "auth/k8s-kind/config",
		fmt.Sprintf(`{"kubernetes_host":"https://kubernetes.default.svc:443","kubernetes_ca_cert":%q,"disable_local_ca_jwt":false}`, anchors["root.crt"]))
	checkFoundationRequest(t, plan[2], "sys/mounts/platform-secrets", `{"type":"kv","options":{"version":"2"}}`)
	checkFoundationRequest(t, plan[3], "platform-secrets/config", `{"cas_required":true}`)

	services := []struct {
		name           string
		serviceAccount string
		paths          []string
	}{
		{"iori", "iori-api", []string{
			"prt-iori/preconditions/v1", "prt-iori/cursors/v1", "prt-iori/vault-digests/v1",
			"prt-iori/cli-session/v1", "prt-iori/vault-route-body/v1",
		}},
		{"kaname", "kaname", []string{
			"prt-kaname/jwks-encryption/v1", "prt-kaname/second-factor-encryption/v1",
		}},
		{"envoy", "envoy-gateway", []string{"prt-envoy/envoy-oidc/v1"}},
	}
	for i, service := range services {
		reader := make(map[string]string)
		initializer := make(map[string]string)
		for _, path := range service.paths {
			reader["platform-secrets/data/"+path] = `"read"`
			initializer["platform-secrets/data/"+path] = `"create", "read"`
			initializer["platform-secrets/metadata/"+path] = `"read"`
		}
		if service.name == "iori" {
			for _, purpose := range []string{"primary", "registration", "vault"} {
				reader["platform-secrets/data/prt-iori/cli-oauth/"+purpose+"/v1/credentials"] = `"read"`
			}
		}

		t.Run(service.name, func(t *testing.T) {
			start := 4 + i*4
			namespace := "prt-" + service.name
			checkFoundationRole(t, plan[start:start+2], service.name+"-reader", namespace, service.serviceAccount, reader)
			checkFoundationRole(t, plan[start+2:start+4], service.name+"-initializer", namespace, service.serviceAccount+"-initializer", initializer)
		})
	}

	checkFoundationRole(t, plan[16:18], "iori-proxy-reader", "prt-iori", "iori-proxy", map[string]string{
		"platform-secrets/data/prt-iori/vault-route-body/v1": `"read"`,
	})
	oauth := make(map[string]string)
	for _, purpose := range []string{"primary", "registration", "vault"} {
		for _, record := range []string{"claim", "credentials"} {
			path := "prt-iori/cli-oauth/" + purpose + "/v1/" + record
			oauth["platform-secrets/data/"+path] = `"create", "read"`
			oauth["platform-secrets/metadata/"+path] = `"read"`
		}
	}
	checkFoundationRole(t, plan[18:20], "iori-oauth-initializer", "prt-iori", "iori-oauth-initializer", oauth)
	checkFoundationRole(t, plan[20:22], "openbao-platform-controller", "prt-openbao", "openbao-platform-controller", map[string]string{
		"auth/k8s-kind/role/iori-oauth-initializer":                       `"read"`,
		"auth/k8s-kind/role/openbao-authorization-controller":             `"read"`,
		"platform-secrets/config":                                         `"read"`,
		"auth/k8s-kind/role/iori-reader":                                  `"read"`,
		"auth/k8s-kind/role/iori-initializer":                             `"read"`,
		"auth/k8s-kind/role/kaname-reader":                                `"read"`,
		"auth/k8s-kind/role/kaname-initializer":                           `"read"`,
		"auth/k8s-kind/role/envoy-reader":                                 `"read"`,
		"auth/k8s-kind/role/envoy-initializer":                            `"read"`,
		"auth/k8s-kind/role/iori-proxy-reader":                            `"read"`,
		"auth/k8s-kind/role/bao-kaname-server":                            `"read"`,
		"auth/k8s-kind/role/bao-kaname-internal":                          `"read"`,
		"auth/k8s-kind/role/bao-kaname-login-edge":                        `"read"`,
		"auth/k8s-kind/role/bao-iori-server":                              `"read"`,
		"auth/k8s-kind/role/bao-openbao-server":                           `"read"`,
		"auth/k8s-kind/role/bao-native-admission-client":                  `"read"`,
		"auth/k8s-kind/role/bao-kaname-bootstrap-signer":                  `"read"`,
		"auth/k8s-kind/role/bao-kaname-client":                            `"read"`,
		"auth/k8s-kind/role/bao-kaname-bootstrap-seeder":                  `"read"`,
		"auth/k8s-kind/role/bao-kaname-mailbox":                           `"read"`,
		"auth/k8s-kind/role/bao-kaname-registration-reader":               `"read"`,
		"auth/k8s-kind/role/bao-iori-api-public-edge":                     `"read"`,
		"auth/k8s-kind/role/bao-iori-api-private-edge":                    `"read"`,
		"auth/k8s-kind/role/bao-iori-api-projection-edge":                 `"read"`,
		"auth/k8s-kind/role/bao-iori-api-vault-edge":                      `"read"`,
		"auth/k8s-kind/role/bao-iori-workload-delivery-edge":              `"read"`,
		"auth/k8s-kind/role/bao-iori-vault-workload-guard-edge":           `"read"`,
		"auth/k8s-kind/role/bao-iori-vault-route-edge":                    `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-server":                   `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-replication":              `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-migrator":                 `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-runtime":                  `"read"`,
		"auth/k8s-kind/role/bao-kaname-postgres-role-writer":              `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-server":                     `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-replication":                `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-migrate":                    `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-api":                        `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-vault-route":                `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-vault-workload-guard":       `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-vault-projection-proof":     `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-vault-projection-reconcile": `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-workload-plan":              `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-workload-fence":             `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-workload-fence-reader":      `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-workload-readback":          `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-wal-observer":               `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-wal-genesis-consumer":       `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-installer":         `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-reader":            `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-lease":             `"read"`,
		"auth/k8s-kind/role/bao-iori-postgres-db-order-lease-manager":     `"read"`,
		"auth/k8s-kind/role/bao-zot-server":                               `"read"`,
		"auth/k8s-kind/role/bao-launch-publisher":                         `"read"`,
		"auth/k8s-kind/role/bao-application-publisher":                    `"read"`,
		"auth/k8s-kind/role/bao-application-publisher-server":             `"read"`,
		"auth/k8s-kind/role/bao-application-publisher-client":             `"read"`,
		"auth/k8s-kind/role/bao-envoy-gateway":                            `"read"`,
		"auth/k8s-kind/role/bao-envoy":                                    `"read"`,
		"auth/k8s-kind/role/bao-envoy-rate-limit":                         `"read"`,
		"auth/k8s-kind/role/bao-public-gateway":                           `"read"`,
		"auth/k8s-kind/role/bao-api-route-proof":                          `"read"`,
		"auth/k8s-kind/role/bao-vault-projection-proof-signing":           `"read"`,
		"auth/k8s-kind/role/bao-delivery-proof":                           `"read"`,
		"auth/k8s-kind/role/bao-workload-owner":                           `"read"`,
		"auth/k8s-kind/role/bao-iori-projection-proof-metadata":           `"read"`,
		"auth/k8s-kind/role/bao-iori-projection-proof-profile":            `"read"`,
		"auth/k8s-kind/role/bao-iori-projection-reconcile-metadata":       `"read"`,
		"auth/k8s-kind/role/bao-iori-projection-reconcile-profile":        `"read"`,
		"auth/k8s-kind/role/bao-iori-oauth-mint":                          `"read"`,
		"auth/k8s-kind/role/bao-api":                                      `"read"`,
		"auth/k8s-kind/role/bao-api-private":                              `"read"`,
		"auth/k8s-kind/role/bao-api-projection":                           `"read"`,
		"auth/k8s-kind/role/bao-wal-owner":                                `"read"`,
		"auth/k8s-kind/role/bao-registry-owner":                           `"read"`,
		"auth/k8s-kind/role/bao-workload-fence":                           `"read"`,
		"auth/k8s-kind/role/bao-workload-guard":                           `"read"`,
		"auth/k8s-kind/role/bao-workload-delivery":                        `"read"`,
		"auth/k8s-kind/role/bao-projection-proof":                         `"read"`,
		"auth/k8s-kind/role/bao-vault-route":                              `"read"`,
		"auth/k8s-kind/role/bao-api-maintenance":                          `"read"`,
		"auth/k8s-kind/role/bao-native-admission":                         `"read"`,
		"auth/k8s-kind/role/bao-workload-observer":                        `"read"`,
		"auth/k8s-kind/role/bao-workload-readback":                        `"read"`,
		"auth/k8s-kind/role/bao-api-to-fence":                             `"read"`,
		"auth/k8s-kind/role/bao-api-to-proof":                             `"read"`,
		"auth/k8s-kind/role/bao-api-to-registry":                          `"read"`,
		"auth/k8s-kind/role/bao-api-to-route":                             `"read"`,
		"auth/k8s-kind/role/bao-api-to-wal":                               `"read"`,
		"auth/k8s-kind/role/bao-controller":                               `"read"`,
		"auth/k8s-kind/role/bao-controller-plan-policy":                   `"read"`,
		"auth/k8s-kind/role/bao-controller-wal":                           `"read"`,
		"auth/k8s-kind/role/bao-fence-to-wal":                             `"read"`,
		"auth/k8s-kind/role/bao-delivery-to-guard":                        `"read"`,
		"auth/k8s-kind/role/bao-guard-to-fence":                           `"read"`,
		"auth/k8s-kind/role/bao-guard-to-policy":                          `"read"`,
		"auth/k8s-kind/role/bao-guard-to-target":                          `"read"`,
		"auth/k8s-kind/role/bao-guard-to-wal":                             `"read"`,
		"auth/k8s-kind/role/bao-proof-to-candidate":                       `"read"`,
		"auth/k8s-kind/role/bao-proof-to-fence":                           `"read"`,
		"auth/k8s-kind/role/bao-proof-to-runtime":                         `"read"`,
		"auth/k8s-kind/role/bao-proof-to-wal":                             `"read"`,
		"auth/k8s-kind/role/bao-reconcile-to-candidate":                   `"read"`,
		"auth/k8s-kind/role/bao-reconcile-to-fence":                       `"read"`,
		"auth/k8s-kind/role/bao-reconcile-to-runtime":                     `"read"`,
		"auth/k8s-kind/role/bao-reconcile-to-wal":                         `"read"`,
		"auth/k8s-kind/role/bao-route-to-proof":                           `"read"`,
		"auth/k8s-kind/role/bao-route-to-wal":                             `"read"`,
		"auth/k8s-kind/role/bao-controller-workload-observer-client":      `"read"`,
		"auth/k8s-kind/role/bao-controller-workload-readback-client":      `"read"`,
		"auth/k8s-kind/role/bao-api-workload-readback-client":             `"read"`,
	})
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

var foundationTestACLRule = regexp.MustCompile(`^path "([a-z0-9/-]+)" \{ capabilities = \[("read"|"create", "read")\] \}$`)

func checkFoundationRole(t *testing.T, requests []baoRequest, name, namespace, serviceAccount string, allowed map[string]string) {
	t.Helper()
	policyPath := "sys/policies/acl/" + name
	if requests[0].Path != policyPath {
		t.Fatalf("got policy path %q, want %q", requests[0].Path, policyPath)
	}
	var payload map[string]string
	if err := json.Unmarshal(requests[0].Data, &payload); err != nil || len(payload) != 1 || payload["policy"] == "" {
		t.Fatalf("invalid %s payload: %s", policyPath, requests[0].Data)
	}

	rules := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(payload["policy"], "\n"), "\n") {
		match := foundationTestACLRule.FindStringSubmatch(line)
		if len(match) != 3 {
			t.Fatalf("unexpected %s ACL rule %q", policyPath, line)
		}
		path, capabilities := match[1], match[2]
		if _, exists := rules[path]; exists {
			t.Fatalf("duplicate %s ACL path %s", policyPath, path)
		}
		rules[path] = capabilities
	}
	if !maps.Equal(rules, allowed) {
		t.Errorf("got %s ACL %v, want %v", policyPath, rules, allowed)
	}

	checkFoundationRequest(t, requests[1], "auth/k8s-kind/role/"+name, fmt.Sprintf(`{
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

func TestOpenBaoFoundationRejectsUnknownAndForeignCatalogKeys(t *testing.T) {
	for _, key := range []platformsecrets.Key{"prt-iori/*", platformsecrets.KanameJWKSEncryption} {
		role := FoundationProxyReader().Role
		if rules, err := foundationSecretRules(role, []platformsecrets.Key{key}, false); err == nil || rules != nil {
			t.Errorf("role %q accepted unallowed key %q with rules %v", role.Name, key, rules)
		}
	}
}
