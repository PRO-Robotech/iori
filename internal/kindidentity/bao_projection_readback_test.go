// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	readbackClient = "oic-0123456789abcdefg"
	readbackHuman  = "auth_jwt_human000"
	readbackWorker = "auth_jwt_worker00"
	readbackCert   = "auth_cert_project0"
	readbackRole   = "iori-projection-reconcile-profile"
)

type projectionReadbackFixture struct {
	issuer, profile, server, client string
	pins                            map[string]string
	responses                       map[string]map[string]any
	calls                           []string
}

func newProjectionReadbackFixture(t *testing.T) *projectionReadbackFixture {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind projection-client CA", 2, 0, now, kindPKICATTL, kindPKITestKey(t), root, rootKey)
	f := &projectionReadbackFixture{
		issuer: kindPKIPublicPEM(issuer), profile: "sha256:" + digest([]byte("expected JWT profile")),
		server: digest([]byte("OpenBao serving SPKI")), client: readbackClient, pins: make(map[string]string),
		responses: make(map[string]map[string]any),
	}
	f.responses["sys/mounts/auth/iori-kind"] = readbackMount("jwt", readbackHuman)
	f.responses["sys/mounts/auth/iori-workload"] = readbackMount("jwt", readbackWorker)
	certMount := readbackMount("cert", readbackCert)
	certConfig := certMount["config"].(map[string]any)
	certConfig["default_lease_ttl"], certConfig["max_lease_ttl"] = float64(30), float64(30)
	f.responses["sys/mounts/auth/iori-projection-cert"] = certMount
	for index, binding := range projectionAccessors {
		role := binding.name()
		f.pins[role+".spki.sha256"] = digest([]byte(role))
		f.responses["auth/iori-projection-cert/certs/"+role] = map[string]any{
			"certificate": f.issuer, "display_name": role, "allowed_common_names": []any{role},
			"token_policies": []any{role}, "token_no_default_policy": true, "token_type": "service",
			"token_ttl": float64(30), "token_max_ttl": float64(30), "token_explicit_max_ttl": float64(30),
			"token_num_uses": float64(0), "token_period": float64(0), "token_bound_cidrs": []any{},
		}
		raw, err := json.MarshalIndent(map[string]any{"path": projectionPaths(binding)}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		f.responses["sys/policies/acl/"+role] = map[string]any{
			"name": role, "policy": strings.ReplaceAll(string(raw), jwtAccessor, readbackHuman),
		}
		entity, alias := kindPKITestID(100+index), kindPKITestID(200+index)
		purpose := binding.purpose
		if purpose == "profile" {
			purpose = "profileRead"
		}
		f.responses["identity/entity/name/"+role] = map[string]any{
			"id": entity, "name": role, "namespace_id": "root", "disabled": false,
			"metadata": map[string]any{"iori_workload": binding.stage, "iori_purpose": purpose},
			"policies": []any{}, "group_ids": []any{}, "direct_group_ids": []any{}, "inherited_group_ids": []any{},
			"merged_entity_ids": nil,
			"aliases": []any{map[string]any{
				"id": alias, "name": role, "canonical_id": entity, "mount_accessor": readbackCert,
				"mount_type": "cert", "mount_path": "auth/iori-projection-cert/", "local": false,
				"merged_from_canonical_ids": nil,
			}},
		}
	}
	return f
}

func readbackMount(kind, accessor string) map[string]any {
	return map[string]any{"type": kind, "accessor": accessor, "local": false,
		"config": map[string]any{"case_sensitive_alias": true, "token_type": "service"}}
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
	}, f.issuer, f.profile, f.server, f.client, f.pins)
}

func (f *projectionReadbackFixture) entity(role string) map[string]any {
	return f.responses["identity/entity/name/"+role]
}

func (f *projectionReadbackFixture) alias(role string) map[string]any {
	return f.entity(role)["aliases"].([]any)[0].(map[string]any)
}

func TestVerifiedProjectionProfileProducesClosedV2Receipt(t *testing.T) {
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
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Version != 2 || receipt.AuthMount != "iori-projection-cert" || receipt.InstallationID != platformInstallationID ||
		receipt.ProfileDigest != f.profile || receipt.ServerSPKI != f.server || receipt.JWTMountAccessor != readbackHuman ||
		receipt.JWTWorkloadMountAccessor != readbackWorker || string(receipt.Subjects) != "{}" ||
		len(receipt.HumanPolicies) != 2 || receipt.HumanPolicies["installationId"] != platformInstallationID ||
		receipt.HumanPolicies["clientId"] != f.client || len(receipt.Workloads) != 2 {
		t.Fatal("the receipt does not match the closed v2 projection and activated human identity")
	}
	wantCalls := []string{"sys/mounts/auth/iori-kind", "sys/mounts/auth/iori-workload", "sys/mounts/auth/iori-projection-cert"}
	for _, stage := range []string{"proof", "reconcile"} {
		if len(receipt.Workloads[stage]) != 2 {
			t.Fatalf("unexpected workload role count for %s", stage)
		}
		for _, purpose := range []string{"metadata", "profileRead"} {
			role := fmt.Sprintf("iori-projection-%s-%s", stage, strings.TrimSuffix(purpose, "Read"))
			item := receipt.Workloads[stage][purpose]
			if len(item) != 4 || item["role"] != role || item["policy"] != role ||
				item["entityId"] != f.entity(role)["id"] || item["certificateSpkiSha256"] != f.pins[role+".spki.sha256"] {
				t.Fatalf("the receipt lost the verified role, entity or pin for %s", role)
			}
			wantCalls = append(wantCalls, "auth/iori-projection-cert/certs/"+role, "sys/policies/acl/"+role, "identity/entity/name/"+role)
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
		{"shared serving key", func(f *projectionReadbackFixture) { f.pins[readbackRole+".spki.sha256"] = f.server }},
		{"missing proof", func(f *projectionReadbackFixture) { delete(f.pins, readbackRole+".spki.sha256") }},
		{"unexpected proof", func(f *projectionReadbackFixture) { f.pins["other.spki.sha256"] = f.server }},
		{"repeated certificate key", func(f *projectionReadbackFixture) {
			f.pins[readbackRole+".spki.sha256"] = f.pins["iori-projection-proof-metadata.spki.sha256"]
		}},
		{"uppercase certificate key", func(f *projectionReadbackFixture) {
			f.pins[readbackRole+".spki.sha256"] = strings.Repeat("C", 64)
		}},
		{"multiple issuer blocks", func(f *projectionReadbackFixture) { f.issuer += f.issuer }},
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
	certPath := "auth/iori-projection-cert/certs/" + readbackRole
	aclPath := "sys/policies/acl/" + readbackRole
	other := "iori-projection-proof-metadata"
	for _, tc := range []struct {
		name   string
		change func(*projectionReadbackFixture)
	}{
		{"shared JWT accessor", func(f *projectionReadbackFixture) {
			f.responses["sys/mounts/auth/iori-workload"]["accessor"] = readbackHuman
		}},
		{"wrong mount type", func(f *projectionReadbackFixture) {
			f.responses["sys/mounts/auth/iori-projection-cert"]["type"] = "jwt"
		}},
		{"wider certificate mount lease", func(f *projectionReadbackFixture) {
			f.responses["sys/mounts/auth/iori-projection-cert"]["config"].(map[string]any)["max_lease_ttl"] = 31
		}},
		{"certificate auth CA drift", func(f *projectionReadbackFixture) {
			f.responses[certPath]["certificate"] = f.issuer + f.issuer
		}},
		{"additional CN", func(f *projectionReadbackFixture) {
			f.responses[certPath]["allowed_common_names"] = []any{readbackRole, "*"}
		}},
		{"non-exact token policy", func(f *projectionReadbackFixture) {
			f.responses[certPath]["token_policies"] = []any{readbackRole, "default"}
		}},
		{"unbounded token", func(f *projectionReadbackFixture) {
			f.responses[certPath]["token_explicit_max_ttl"] = 0
		}},
		{"other ACL name", func(f *projectionReadbackFixture) { f.responses[aclPath]["name"] = other }},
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
		{"unrelated entity policy", func(f *projectionReadbackFixture) {
			f.entity(readbackRole)["policies"] = []any{"privileged"}
		}},
		{"inherited access", func(f *projectionReadbackFixture) {
			f.entity(readbackRole)["inherited_group_ids"] = []any{kindPKITestID(308)}
		}},
		{"wrong entity purpose", func(f *projectionReadbackFixture) {
			f.entity(readbackRole)["metadata"].(map[string]any)["iori_purpose"] = "metadata"
		}},
		{"disabled workload entity", func(f *projectionReadbackFixture) {
			f.entity(readbackRole)["disabled"] = true
		}},
		{"additional alias", func(f *projectionReadbackFixture) {
			f.entity(readbackRole)["aliases"] = []any{f.alias(readbackRole), f.alias(other)}
		}},
		{"wrong alias accessor", func(f *projectionReadbackFixture) {
			f.alias(readbackRole)["mount_accessor"] = readbackWorker
		}},
		{"wrong alias name", func(f *projectionReadbackFixture) { f.alias(readbackRole)["name"] = other }},
		{"alias outside its entity", func(f *projectionReadbackFixture) {
			f.alias(readbackRole)["canonical_id"] = f.entity(other)["id"]
		}},
		{"reused alias ID", func(f *projectionReadbackFixture) { f.alias(readbackRole)["id"] = f.alias(other)["id"] }},
		{"missing role", func(f *projectionReadbackFixture) { delete(f.responses, certPath) }},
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
