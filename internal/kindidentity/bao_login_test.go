// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const platformLoginTestOrigin = "https://openbao.prt-openbao.svc.cluster.local:8200"

func TestPlatformJWTPlanInstallsOnlyWorkloadRole(t *testing.T) {
	ca := platformLoginTestCA(t)
	plan, err := platformJWTPlan(ca)
	if err != nil {
		t.Fatal(err)
	}
	mount := map[string]any{"type": "jwt", "local": false, "config": map[string]any{"case_sensitive_alias": true, "token_type": "service"}}
	config := map[string]any{
		"bound_issuer": "https://kaname.prt-kaname.svc.cluster.local:9096",
		"default_role": "", "jwks_ca_pem": ca,
		"jwks_url":           "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json",
		"jwt_supported_algs": "ES256", "skip_jwks_validation": true,
	}
	role := platformLoginTestBaseRole()
	role["bound_audiences"] = platformLoginTestOrigin + "/workload"
	role["bound_claims_type"] = "string"
	role["bound_claims"] = map[string]any{"kaname_principal_type": "service_account"}
	role["token_policies_template_claims"] = true
	role["token_policies"] = []any{"iori-workload-v1-{{.kaname_sa_key_id}}"}
	role["user_claim"] = "kaname_sa_key_id"
	want := []struct {
		path string
		data map[string]any
	}{
		{"sys/auth/iori-kind", mount},
		{"sys/auth/iori-workload", mount},
		{"auth/iori-kind/config", config},
		{"auth/iori-workload/config", config},
		{"auth/iori-workload/role/kaname", role},
	}
	if len(plan) != len(want) {
		t.Fatalf("got %d JWT bootstrap requests, want %d", len(plan), len(want))
	}
	for i, request := range plan {
		var data map[string]any
		if request.Path != want[i].path || json.Unmarshal(request.Data, &data) != nil || !reflect.DeepEqual(data, want[i].data) {
			t.Fatalf("unexpected JWT bootstrap request %d", i)
		}
	}
}

func TestPlatformJWTPlanRejectsInvalidCA(t *testing.T) {
	ca := platformLoginTestCA(t)
	for _, invalid := range []string{"", "invalid", " " + ca, ca + ca, ca + "extra content",
		"-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"} {
		if plan, err := platformJWTPlan(invalid); plan != nil || err == nil {
			t.Fatal("bootstrap accepted an invalid CA")
		}
		if h, p, w, wp, err := platformLoginDigests(invalid); h != "" || p != "" || w != "" || wp != "" || err == nil {
			t.Fatal("calculated digests for an invalid CA")
		}
	}
}

func TestPlatformHumanRolePinsEnrolledOAuthClient(t *testing.T) {
	const client = "oic-0123456789abcdefg"
	role, err := platformHumanRole(client)
	if err != nil {
		t.Fatal(err)
	}
	want := platformLoginTestBaseRole()
	want["bound_claims_type"] = "string"
	want["bound_claims"] = map[string]any{"client_id": client, "kaname_principal_type": "user"}
	want["token_policies_template_claims"] = true
	want["token_policies"] = []any{fmt.Sprintf("iori-human-v1-%x-{{.sub}}", sha256.Sum256([]byte("iori-mvp")))}
	if !reflect.DeepEqual(role, want) {
		t.Fatal("human role differs from the precise installation and OAuth profile")
	}
	for _, invalid := range []string{"", "ic-0123456789abcdefg", "oic-0123456789abcdefo", client + "\n", client + "1", strings.ToUpper(client)} {
		if role, err := platformHumanRole(invalid); role != nil || err == nil {
			t.Fatal("human role accepted an invalid OAuth client ID")
		}
	}
}

func TestPlatformLoginDigestsPreservePublicPEM(t *testing.T) {
	ca := platformLoginTestCA(t)
	human, profile, workload, workloadProfile, err := platformLoginDigests(ca)
	if err != nil {
		t.Fatal(err)
	}
	if human == workload || profile == workloadProfile || len(human) != 71 || len(profile) != 71 {
		t.Fatal("human and workload must have distinct tagged profile digests")
	}
	windowsCA := strings.ReplaceAll(ca, "\n", "\r\n")
	newHuman, newProfile, newWorkload, newWorkloadProfile, err := platformLoginDigests(windowsCA)
	if err != nil || newHuman == human || newProfile == profile || newWorkload == workload || newWorkloadProfile == workloadProfile {
		t.Fatal("profile digests must include the exact source PEM bytes")
	}
}

func TestPlatformLoginBytesMatchHelm(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("Helm is required for the chart serialization comparison")
	}
	ca := platformLoginTestCA(t)
	for _, tc := range []struct {
		name string
		ca   string
	}{
		{"PEM", ca},
		{"PEM with CRLF", strings.ReplaceAll(ca, "\n", "\r\n") + "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platformLoginCompareHelm(t, helm, tc.ca)
		})
	}
}

func platformLoginCompareHelm(t *testing.T, helm, ca string) {
	t.Helper()
	// Both chart entry points serialize the public documents identically.
	// The deferred configuration with an explicit CA renders client-side.
	values, err := json.Marshal(map[string]any{
		"kanameCaPem": ca, "humanTokenPolicies": map[string]any{"installationId": "iori-mvp", "deferred": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	chart := "../../deploy/kind-mvp/prerequisites/helm/openbao-jwt-bootstrap"
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helm, "template", "openbao-jwt-authority", chart, "-n", "prt-openbao",
		"--dry-run=client", "--kubeconfig", kubeconfig, "-f", "-")
	cmd.Stdin = bytes.NewReader(values)
	manifest, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("render JWT profile: %v\n%s", err, manifest)
	}
	var rendered struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal(manifest, &rendered); err != nil {
		t.Fatal(err)
	}
	if rendered.Data["kaname-ca.crt"] != ca {
		t.Fatal("Helm did not preserve the exact public CA bytes")
	}
	var helmPlan []baoRequest
	if err := json.Unmarshal([]byte(rendered.Data["bootstrap-requests.json"]), &helmPlan); err != nil {
		t.Fatal(err)
	}
	plan, err := platformJWTPlan(ca)
	if err != nil || !reflect.DeepEqual(plan, helmPlan) {
		t.Fatal("Go bootstrap requests differ from Helm bytes")
	}
	config, err := platformLoginJWTConfig(ca)
	if err != nil {
		t.Fatal(err)
	}
	for file, payload := range map[string]any{
		"jwt-config.json":               config,
		"jwt-role.json":                 platformBaseJWTRole(),
		"jwt-workload-role.json":        platformWorkloadRole(),
		"jwt-human-token-policies.json": platformDeferredJWTPolicy{Deferred: true, InstallationID: "iori-mvp"},
	} {
		data, err := json.Marshal(payload)
		if err != nil || string(data) != rendered.Data[file] {
			t.Fatalf("Go encoding differs from %s in the Helm ConfigMap", file)
		}
	}
	data := rendered.Data
	wantHumanRevision := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(
		"iori-openbao-jwt-profile-input-v1\x00iori-kind\x00"+data["jwt-config.json"]+"\x00"+data["jwt-role.json"]+"\x00"+data["jwt-human-token-policies.json"])))
	wantWorkloadRevision := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(
		"iori-openbao-jwt-profile-input-v1\x00iori-workload\x00"+data["jwt-config.json"]+"\x00"+data["jwt-workload-role.json"]+"\x00")))
	wantHumanProfile := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(
		"iori-openbao-profile-v1\x00"+platformLoginTestOrigin+"\x00\x00iori-kind\x00kaname\x00"+wantHumanRevision)))
	wantWorkloadProfile := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(
		"iori-openbao-profile-v1\x00"+platformLoginTestOrigin+"\x00\x00iori-workload\x00kaname\x00"+wantWorkloadRevision)))
	humanRevision, humanProfile, workloadRevision, workloadProfile, err := platformLoginDigests(ca)
	if err != nil || humanRevision != wantHumanRevision || humanProfile != wantHumanProfile ||
		workloadRevision != wantWorkloadRevision || workloadProfile != wantWorkloadProfile {
		t.Fatal("Go digests differ from the digest input bytes rendered by Helm")
	}
}

func platformLoginTestBaseRole() map[string]any {
	return map[string]any{
		"bound_audiences": platformLoginTestOrigin, "clock_skew_leeway": "-1", "expiration_leeway": "-1", "groups_claim": "",
		"not_before_leeway": "-1", "role_type": "jwt", "token_explicit_max_ttl": "5s", "token_max_ttl": "5s",
		"token_no_default_policy": true, "token_period": "0s", "token_policies_template_claims": false, "token_ttl": "5s",
		"token_type": "service", "user_claim": "sub", "user_claim_json_pointer": false, "verbose_oidc_logging": false,
	}
}

func platformLoginTestCA(t *testing.T) string {
	t.Helper()
	now := time.Now()
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 91, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind kaname-server CA", 92, 0, now, kindPKICATTL, kindPKITestKey(t), root, rootKey)
	return kindPKIPublicPEM(issuer)
}
