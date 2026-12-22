// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestProjectionPlanPreparesD5DatabaseMounts(t *testing.T) {
	plan := nativeApplicationTestPlan(t, fullKindPKIProfile)
	want := []struct {
		path string
		data map[string]any
	}{
		{"sys/mounts/iori-d5-kv", map[string]any{"type": "kv", "options": map[string]any{"version": "2"}}},
		{"sys/auth/iori-d5-cert", map[string]any{"type": "cert", "local": false, "config": map[string]any{
			"case_sensitive_alias": true, "token_type": "service", "default_lease_ttl": "30s", "max_lease_ttl": "30s",
		}}},
	}
	start := 6 // The application KV mount and five JWT requests precede the D5 mounts.
	if len(plan) < start+len(want) {
		t.Fatal("native bootstrap omitted D5 database mount requests")
	}
	for i, expected := range want {
		request := plan[start+i]
		var data map[string]any
		if request.Path != expected.path || json.Unmarshal(request.Data, &data) != nil || !reflect.DeepEqual(data, expected.data) {
			t.Fatalf("unexpected D5 bootstrap request at %s", expected.path)
		}
	}
	base := nativeApplicationTestPlan(t, unifiedKindPKIProfile)
	if len(base) != len(plan)-len(want) || base[start].Path != "sys/policies/acl/iori-projection-proof-metadata" {
		t.Fatal("base must keep the Kubernetes projection roles while omitting the D5 database mounts")
	}
	for _, request := range base {
		for _, retired := range want {
			if request.Path == retired.path {
				t.Fatalf("base unexpectedly includes %s", retired.path)
			}
		}
	}
	database := nativeApplicationTestPlan(t, databaseKindPKIProfile)
	if !slices.EqualFunc(database, base, func(got, want baoRequest) bool { return got.Path == want.Path }) {
		t.Fatal("database must use the same native application bootstrap paths as base")
	}
}

func TestProjectionPlanGrantsOnlyClosedProjectionACLs(t *testing.T) {
	read := map[string]any{"capabilities": []any{"read"}}
	reconcile := map[string]any{"capabilities": []any{"read", "create", "update"}}
	profile := map[string]any{
		"sys/mounts/auth/iori-kind":      read,
		"auth/iori-kind/config":          read,
		"auth/iori-kind/role/kaname":     read,
		"sys/mounts/auth/iori-workload":  read,
		"auth/iori-workload/config":      read,
		"auth/iori-workload/role/kaname": read,
		"identity/lookup/entity": map[string]any{
			"capabilities":        []any{"update"},
			"required_parameters": []any{"alias_mount_accessor", "alias_name"},
			"allowed_parameters": map[string]any{
				"alias_mount_accessor": []any{"{{iori:auth-accessor:iori-kind}}"}, "alias_name": []any{"usr*"},
			},
		},
	}
	const workload = "sys/policies/acl/iori-workload-v1-soc*"
	human := "sys/policies/acl/iori-human-v1-" + digest([]byte("iori-mvp")) + "-usr*"
	want := map[string]map[string]any{
		"proof-metadata":     {workload: read, human: read},
		"reconcile-metadata": {workload: reconcile, human: reconcile},
		"proof-profile":      profile,
		"reconcile-profile":  profile,
	}
	got := make(map[string]map[string]any)
	for _, request := range nativeApplicationTestPlan(t, unifiedKindPKIProfile) {
		role, projection := strings.CutPrefix(request.Path, "sys/policies/acl/iori-projection-")
		if !projection {
			continue
		}
		var body map[string]string
		var acl map[string]map[string]any
		if got[role] != nil || json.Unmarshal(request.Data, &body) != nil || len(body) != 1 ||
			json.Unmarshal([]byte(body["policy"]), &acl) != nil || len(acl) != 1 || acl["path"] == nil {
			t.Fatalf("invalid or repeated projection policy for %s", role)
		}
		got[role] = acl["path"]
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("native bootstrap must grant exactly the closed projection ACLs, got %v", got)
	}
}

func TestProjectionPlanBindsOnlyTheFourKubernetesRoles(t *testing.T) {
	owners := map[string]string{
		"iori-projection-proof-metadata":     "iori-api",
		"iori-projection-proof-profile":      "iori-api",
		"iori-projection-reconcile-metadata": "iori-vault-projection-reconcile",
		"iori-projection-reconcile-profile":  "iori-vault-projection-reconcile",
	}
	for _, request := range nativeApplicationTestPlan(t, unifiedKindPKIProfile) {
		if strings.Contains(request.Path, "iori-projection-cert") || strings.HasPrefix(request.Path, "identity/") {
			t.Fatalf("bootstrap included a retired projection identity path %s", request.Path)
		}
		role, ok := strings.CutPrefix(request.Path, "auth/k8s-kind/role/")
		if !ok || role == "openbao-platform-authorization" {
			continue
		}
		owner, found := owners[role]
		delete(owners, role)
		want := map[string]any{
			"bound_service_account_names": []any{owner}, "bound_service_account_namespaces": []any{"prt-iori"},
			"audience": "vault://prt-iori/" + role, "alias_name_source": "serviceaccount_uid",
			"token_policies": []any{role}, "token_type": "service", "token_no_default_policy": true,
			"token_ttl": float64(30), "token_max_ttl": float64(30), "token_explicit_max_ttl": float64(30),
			"token_period": float64(0), "token_num_uses": float64(0),
		}
		var data map[string]any
		if !found || json.Unmarshal(request.Data, &data) != nil || !reflect.DeepEqual(data, want) {
			t.Fatalf("unexpected OpenBao Kubernetes role %s", role)
		}
	}
	if len(owners) != 0 {
		t.Fatalf("missing OpenBao Kubernetes roles %v", owners)
	}
}

func nativeApplicationTestPlan(t *testing.T, profile kindPKIProfile) []baoRequest {
	t.Helper()
	ca := platformLoginTestCA(t)
	jwt, err := platformJWTPlan(ca)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := projectionPlan(jwt, profile)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func checkOpenBaoApplicationBootstrap(t *testing.T, ctx context.Context, b baoClient, token string, anchors map[string]string) {
	t.Helper()
	read := func(path string) map[string]any {
		t.Helper()
		var value struct {
			Data map[string]any `json:"data"`
		}
		if err := b.call(ctx, http.MethodGet, path, token, nil, &value); err != nil || value.Data == nil {
			t.Fatalf("cannot confirm OpenBao public configuration at %s: %v", path, err)
		}
		return value.Data
	}
	human, err := b.accessor(ctx, token, "iori-kind", "jwt")
	if err != nil {
		t.Fatal(err)
	}
	worker, err := b.accessor(ctx, token, "iori-workload", "jwt")
	if err != nil || worker == human {
		t.Fatal("missing separate workload JWT identity")
	}
	for _, mount := range []string{"iori-kind", "iori-workload"} {
		data := read("auth/" + mount + "/config")
		if data["jwks_ca_pem"] != anchors["kaname-server.ca.crt"] ||
			data["bound_issuer"] != "https://kaname.prt-kaname.svc.cluster.local:9096" ||
			!reflect.DeepEqual(data["jwt_supported_algs"], []any{"ES256"}) {
			t.Fatalf("unexpected JWT trust at %s", mount)
		}
	}
	if err := b.call(ctx, http.MethodGet, "auth/iori-kind/role/kaname", token, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 404") {
		t.Fatal("a human login role must not exist before OAuth enrollment")
	}
	service := read("auth/iori-workload/role/kaname")
	if service["user_claim"] != "kaname_sa_key_id" || service["token_no_default_policy"] != true ||
		!reflect.DeepEqual(service["bound_audiences"], []any{"https://openbao.prt-openbao.svc.cluster.local:8200/workload"}) {
		t.Fatal("unexpected service identity or audience")
	}
	if _, exists := read("sys/auth")["iori-projection-cert/"]; exists {
		t.Fatal("legacy projection certificate auth mount is present")
	}
	checkControllerPolicy(t, ctx, b, token, anchors)
}

// Exercise the policy with an isolated token limited to the controller's ACL.
// A second activation must reuse the role without issuing another write.
func checkControllerPolicy(t *testing.T, ctx context.Context, b baoClient, token string, anchors map[string]string) {
	t.Helper()
	grant, err := json.Marshal(map[string]any{"policies": []string{authorizationControllerRole().Name}, "no_default_policy": true, "ttl": "1m"})
	if err != nil {
		t.Fatal(err)
	}
	var scoped struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	if err := b.call(ctx, http.MethodPost, "auth/token/create", token, grant, &scoped); err != nil || scoped.Auth.Token == "" {
		t.Fatalf("issuing a test controller token: %v", err)
	}
	read := func(ctx context.Context, path string) (map[string]any, error) {
		var value struct {
			Data map[string]any `json:"data"`
		}
		err := b.call(ctx, http.MethodGet, path, scoped.Auth.Token, nil, &value)
		if err != nil && path == platformHumanRolePath && strings.HasSuffix(err.Error(), "HTTP 404") {
			return nil, errPlatformRoleMissing
		}
		return value.Data, err
	}
	var writes int
	write := func(ctx context.Context, path string, body map[string]any) error {
		writes++
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		return b.call(ctx, http.MethodPost, path, scoped.Auth.Token, payload, nil)
	}
	ca := anchors["kaname-server.ca.crt"]
	const client = "oic-0123456789abcdefg"
	for range 2 {
		if err := activatePlatformLogin(ctx, read, write, ca, client); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 1 {
		t.Fatal("unexpected number of writes for a repeated activation")
	}
	role, err := platformHumanRole(client)
	if err != nil {
		t.Fatal(err)
	}
	if err := write(ctx, platformHumanRolePath, role); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("controller should be unable to update an existing role: %v", err)
	}
	_, profile, _, _, err := platformLoginDigests(ca)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := verifiedProjectionProfile(ctx, read, profile, digest([]byte("server")), client)
	if err != nil {
		t.Fatal(err)
	}
	var result projectionReadback
	if json.Unmarshal(raw, &result) != nil || result.Version != 3 || result.HumanTokenPolicies["clientId"] != client || len(result.Workloads) != 2 {
		t.Fatal("invalid authorization receipt")
	}
}
