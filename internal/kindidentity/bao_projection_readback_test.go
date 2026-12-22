// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	readbackClient = "oic-0123456789abcdefg"
	readbackHuman  = "auth_jwt_human000"
	readbackWorker = "auth_jwt_worker00"
	readbackKube   = "auth_kubernetes_project0"
	readbackRole   = "iori-projection-reconcile-profile"
)

type projectionReadbackFixture struct {
	profile, server, client string
	responses               map[string]map[string]any
	calls                   []string
}

func newProjectionReadbackFixture(t *testing.T) *projectionReadbackFixture {
	t.Helper()
	f := &projectionReadbackFixture{
		profile: "sha256:" + digest([]byte("expected JWT profile")),
		server:  digest([]byte("OpenBao serving SPKI")),
		client:  readbackClient,
		responses: map[string]map[string]any{
			"sys/mounts/auth/iori-kind":     readbackMount("jwt", readbackHuman),
			"sys/mounts/auth/iori-workload": readbackMount("jwt", readbackWorker),
			"sys/mounts/auth/k8s-kind":      readbackMount("kubernetes", readbackKube),
		},
	}
	for _, access := range projectionAccessors {
		binding := access.binding()
		f.responses[access.path()] = map[string]any{
			"bound_service_account_names": []any{binding.ServiceAccount}, "bound_service_account_namespaces": []any{"prt-iori"},
			"bound_service_account_namespace_selector": "", "audience": binding.Audience, "alias_name_source": "serviceaccount_uid",
			"token_policies": []any{binding.Role}, "token_no_default_policy": true, "token_type": "service",
			"token_ttl": float64(30), "token_max_ttl": float64(30), "token_explicit_max_ttl": float64(30),
			"token_num_uses": float64(0), "token_period": float64(0), "token_bound_cidrs": []any{}, "token_strictly_bind_ip": false,
		}
		raw, err := json.MarshalIndent(map[string]any{"path": projectionPaths(access)}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		f.responses["sys/policies/acl/"+binding.Policy] = map[string]any{
			"name": binding.Policy, "policy": strings.ReplaceAll(string(raw), jwtAccessor, readbackHuman),
		}
	}
	return f
}

func readbackMount(kind, accessor string) map[string]any {
	return map[string]any{"type": kind, "accessor": accessor, "local": false,
		"config": map[string]any{"case_sensitive_alias": kind == "jwt", "token_type": "default-service"}}
}

func (f *projectionReadbackFixture) verify(ctx context.Context) ([]byte, error) {
	f.calls = nil
	return verifiedProjectionProfile(ctx, func(_ context.Context, path string) (map[string]any, error) {
		f.calls = append(f.calls, path)
		response, ok := f.responses[path]
		if !ok {
			return nil, errors.New("unexpected read of " + path)
		}
		return response, nil
	}, f.profile, f.server, f.client)
}

func TestVerifiedProjectionProfileProducesClosedV3Receipt(t *testing.T) {
	f := newProjectionReadbackFixture(t)
	raw, err := f.verify(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Version                  int                                     `json:"version"`
		AuthMount                string                                  `json:"authMount"`
		ServerSPKI               string                                  `json:"serverSpkiSha256"`
		InstallationID           string                                  `json:"installationId"`
		ProfileDigest            string                                  `json:"profileDigest"`
		JWTMountAccessor         string                                  `json:"jwtMountAccessor"`
		JWTWorkloadMountAccessor string                                  `json:"jwtWorkloadMountAccessor"`
		Subjects                 json.RawMessage                         `json:"subjects"`
		HumanPolicies            map[string]string                       `json:"humanTokenPolicies"`
		Workloads                map[string]map[string]map[string]string `json:"workloads"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	if !validAuthorizationProfile(string(raw)) || receipt.Version != 3 || receipt.AuthMount != "k8s-kind" ||
		receipt.InstallationID != platformInstallationID || receipt.ProfileDigest != f.profile || receipt.ServerSPKI != f.server ||
		receipt.JWTMountAccessor != readbackHuman || receipt.JWTWorkloadMountAccessor != readbackWorker || string(receipt.Subjects) != "{}" ||
		len(receipt.HumanPolicies) != 2 || receipt.HumanPolicies["installationId"] != platformInstallationID ||
		receipt.HumanPolicies["clientId"] != f.client || len(receipt.Workloads) != 2 {
		t.Fatal("the receipt does not match the closed v3 projection and activated human identity")
	}
	wantCalls := []string{"sys/mounts/auth/iori-kind", "sys/mounts/auth/iori-workload", "sys/mounts/auth/k8s-kind"}
	for _, stage := range []struct{ name, serviceAccount string }{
		{"proof", "iori-api"}, {"reconcile", "iori-vault-projection-reconcile"},
	} {
		if len(receipt.Workloads[stage.name]) != 2 {
			t.Fatalf("unexpected workload role count for %s", stage.name)
		}
		for _, purpose := range []string{"metadata", "profileRead"} {
			role := "iori-projection-" + stage.name + "-" + strings.TrimSuffix(purpose, "Read")
			item := receipt.Workloads[stage.name][purpose]
			if len(item) != 5 || item["role"] != role || item["policy"] != role ||
				item["namespace"] != "prt-iori" || item["serviceAccount"] != stage.serviceAccount ||
				item["audience"] != "vault://prt-iori/"+role {
				t.Fatalf("the receipt lost the verified Kubernetes binding for %s", role)
			}
			wantCalls = append(wantCalls, "auth/k8s-kind/role/"+role, "sys/policies/acl/"+role)
		}
	}
	if !slices.Equal(f.calls, wantCalls) {
		t.Fatalf("the verifier used unexpected API paths: %v", f.calls)
	}
}

func TestVerifiedProjectionProfileRejectsInvalidPublicInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*projectionReadbackFixture)
	}{
		{"unscoped digest", func(f *projectionReadbackFixture) { f.profile = strings.TrimPrefix(f.profile, "sha256:") }},
		{"invalid OAuth client", func(f *projectionReadbackFixture) { f.client = "bootstrap" }},
		{"zero serving key", func(f *projectionReadbackFixture) { f.server = strings.Repeat("0", 64) }},
		{"uppercase serving key", func(f *projectionReadbackFixture) { f.server = strings.Repeat("C", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectionReadbackFixture(t)
			tc.change(f)
			if raw, err := f.verify(t.Context()); err == nil || raw != nil || len(f.calls) != 0 {
				t.Fatal("an invalid trust input reached OpenBao or produced a receipt")
			}
		})
	}
}

func TestVerifiedProjectionProfileRejectsPolicyAndIdentityDrift(t *testing.T) {
	const rolePath = "auth/k8s-kind/role/" + readbackRole
	const aclPath = "sys/policies/acl/" + readbackRole
	for _, tc := range []struct {
		name   string
		change func(*projectionReadbackFixture)
	}{
		{"shared JWT accessor", func(f *projectionReadbackFixture) {
			f.responses["sys/mounts/auth/iori-workload"]["accessor"] = readbackHuman
		}},
		{"wrong mount type", func(f *projectionReadbackFixture) {
			f.responses["sys/mounts/auth/k8s-kind"]["type"] = "jwt"
		}},
		{"extra account", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["bound_service_account_names"] = []any{"iori-vault-projection-reconcile", "*"}
		}},
		{"former proof account", func(f *projectionReadbackFixture) {
			f.responses["auth/k8s-kind/role/iori-projection-proof-metadata"]["bound_service_account_names"] = []any{"iori-proxy"}
		}},
		{"foreign namespace", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["bound_service_account_namespaces"] = []any{"prt-openbao"}
		}},
		{"namespace selector", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["bound_service_account_namespace_selector"] = "matchLabels: {}"
		}},
		{"swapped audience", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["audience"] = "vault://prt-iori/iori-projection-reconcile-metadata"
		}},
		{"name alias", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["alias_name_source"] = "serviceaccount_name"
		}},
		{"additional token policy", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_policies"] = []any{readbackRole, "default"}
		}},
		{"legacy privileged policy", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["policies"] = []any{"root"}
		}},
		{"default token policy", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_no_default_policy"] = false
		}},
		{"changed token type", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_type"] = "batch"
		}},
		{"changed token lifetime", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_ttl"] = 60
		}},
		{"changed maximum token lifetime", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_max_ttl"] = 60
		}},
		{"unbounded token", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_explicit_max_ttl"] = 0
		}},
		{"changed token period", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_period"] = 30
		}},
		{"changed token use limit", func(f *projectionReadbackFixture) {
			f.responses[rolePath]["token_num_uses"] = 1
		}},
		{"other ACL name", func(f *projectionReadbackFixture) {
			f.responses[aclPath]["name"] = "iori-projection-proof-metadata"
		}},
		{"wrong JWT accessor in ACL", func(f *projectionReadbackFixture) {
			acl := f.responses[aclPath]
			acl["policy"] = strings.ReplaceAll(acl["policy"].(string), readbackHuman, readbackWorker)
		}},
		{"broad ACL", func(f *projectionReadbackFixture) {
			f.responses[aclPath]["policy"] = `{"path":{"*":{"capabilities":["read","update","sudo"]}}}`
		}},
		{"duplicate ACL fields", func(f *projectionReadbackFixture) {
			acl := f.responses[aclPath]
			acl["policy"] = `{"path":{"*":{"capabilities":["sudo"]}},` + strings.TrimPrefix(acl["policy"].(string), "{")
		}},
		{"missing role", func(f *projectionReadbackFixture) { delete(f.responses, rolePath) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectionReadbackFixture(t)
			tc.change(f)
			if raw, err := f.verify(t.Context()); err == nil || raw != nil {
				t.Fatal("a mismatched OpenBao record produced a receipt")
			}
		})
	}
}
