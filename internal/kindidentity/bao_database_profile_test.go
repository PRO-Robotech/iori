// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var kindDatabaseTestRoles = []string{
	"d5-lease-client",
	"d5-lease-server",
	"d5-signer-wal",
	"iori-controller-cnpg-audit-reader-client",
	"iori-controller-database-provider-server",
	"iori-controller-openbao-audit-client",
	"iori-postgres-db-order-lease",
	"iori-postgres-db-order-qualification",
	"iori-postgres-db-order-qualification-directory",
	"iori-postgres-db-order-proxy-qualification",
	"iori-postgres-db-order-proxy-qualification-directory",
	"iori-proxy-to-database-binding-lease-client",
	"iori-proxy-to-database-data-lease-client",
	"iori-proxy-to-database-metadata-client",
	"iori-proxy-to-database-target-client",
	"iori-proxy-to-kaname-registration-client",
}

func TestIoriDatabaseCertificateProfile(t *testing.T) {
	roles := func(profile kindPKIProfile) []string {
		var names []string
		for _, role := range profile.roles() {
			names = append(names, role.namespace+"/"+role.name)
		}
		return names
	}
	want := roles(baseKindPKIProfile)
	for _, name := range kindDatabaseTestRoles {
		want = append(want, "prt-iori/"+name)
	}
	want = append(want, "prt-openbao/openbao-platform-database-client", "prt-openbao/openbao-platform-database-server",
		"prt-openbao/openbao-native-audit-server", "prt-openbao/"+databaseOperatorFenceRole)
	want = append(want, "prt-cnpg/iori-cnpg-tenant-server")
	for _, name := range kindCNPGNativeAuditTestRoles {
		want = append(want, "prt-cnpg/"+name)
	}
	got := roles(databaseKindPKIProfile)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("database roles = %v, want %v", got, want)
	}
}

var kindCNPGNativeAuditTestRoles = []string{
	"iori-cnpg-audit-reader-server", "iori-cnpg-audit-lifecycle-server", "iori-cnpg-audit-events-server",
	"iori-cnpg-audit-lifecycle-client", "iori-cnpg-audit-events-client", "iori-cnpg-audit-cut-signing", "iori-cnpg-guard-lease-signing",
	"iori-cnpg-qualification-target-client", "iori-cnpg-qualification-wal-client", "iori-cnpg-qualification-postgres-client",
	"iori-cnpg-qualification-directory-client", "iori-cnpg-qualification-capture-signing",
}

func TestUnifiedCertificateProfileSelection(t *testing.T) {
	for _, tc := range []struct {
		env     string
		profile kindPKIProfile
		ok      bool
	}{
		{"", baseKindPKIProfile, true},
		{"iori-base", baseKindPKIProfile, true},
		{"iori-database", databaseKindPKIProfile, true},
		{"full", 0, false},
		{"iori-database ", 0, false},
	} {
		t.Setenv("IORI_CERTIFICATE_PROFILE", tc.env)
		got, err := configuredKindPKIProfile()
		if (err == nil) != tc.ok || got != tc.profile {
			t.Fatalf("configured profile %q: got %v, %v", tc.env, got, err)
		}
	}
	for _, profile := range []kindPKIProfile{baseKindPKIProfile, databaseKindPKIProfile} {
		for _, annotation := range []map[string]string{
			nil,
			{"iori.pro-robotech.io/certificate-profile": "iori-database"},
			{"iori.pro-robotech.io/certificate-profile": ""},
			{"iori.pro-robotech.io/certificate-profile": "full"},
		} {
			var cm publishedConfigMap
			cm.Metadata.Annotations = annotation
			want := profile == baseKindPKIProfile && annotation == nil ||
				profile == databaseKindPKIProfile && annotation["iori.pro-robotech.io/certificate-profile"] == "iori-database"
			if err := requireTrustManagerProfile(cm, profile); (err == nil) != want {
				t.Fatalf("trust-manager profile %v with %v: got %v", annotation, profile, err)
			}
		}
	}
}

func TestIoriDatabaseFoundationAddsOnlyDatabaseRolesAndAuditAuthority(t *testing.T) {
	_, anchors := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	base, err := foundationPlan(anchors["root.crt"], unifiedKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	database, err := foundationPlan(anchors["root.crt"], databaseKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	if len(database) != len(base)+12 {
		t.Fatalf("database foundation added %d requests, want twelve", len(database)-len(base))
	}
	hashPaths := [...]string{"sys/policies/acl/iori-database-audit", "sys/policies/acl/iori-database-current-audit"}
	const hashACL = `{"path":{"sys/audit-hash/mvp":{"capabilities":["update"],"required_parameters":["input"],"allowed_parameters":{"input":[]}}}}`
	for _, path := range hashPaths {
		index := slices.IndexFunc(database, func(request baoRequest) bool { return request.Path == path })
		if index == -1 {
			t.Fatal("database foundation lacks the exact audit hash ACL")
		}
		var policy map[string]string
		if err := json.Unmarshal(database[index].Data, &policy); err != nil || len(policy) != 1 || policy["policy"] != hashACL {
			t.Fatal("database foundation installed an unexpected audit hash ACL")
		}
		database = slices.Delete(database, index, index+1)
	}
	for _, role := range [...]struct {
		name, account, ns string
		paths             []string
	}{
		{"iori-database-v2-runtime-material", "iori-controller", "prt-iori", []string{"fingerprint/v1", "issuance-seed/v1", "permit-seed/v1", "outcome-seed/v1", "resources-seed/v1", "publication-seed/v1"}},
		{"iori-database-v2-platform-material", "openbao-platform-controller", "prt-openbao", []string{"grant-seed/v1", "enrollment-lease-seed/v1"}},
		{"iori-database-v2-proxy-material", "iori-proxy", "prt-iori", []string{"admission-seed/v1", "approval-seed/v1"}},
	} {
		index := slices.IndexFunc(database, func(r baoRequest) bool { return r.Path == "sys/policies/acl/"+role.name })
		if index < 0 || index+1 >= len(database) {
			t.Fatalf("database foundation lacks %s", role.name)
		}
		paths := make(map[string]string, len(role.paths))
		for _, path := range role.paths {
			paths[databaseV2MountPath+path] = `"read"`
		}
		checkFoundationRole(t, database[index:index+2], role.name, role.ns, role.account, paths)
		database = slices.Delete(database, index, index+2)
	}
	additional := database[len(base):]
	checkFoundationRole(t, additional[:2], "iori-d5-lease-key-initializer", "prt-iori", "iori-d5-lease-key-initializer", map[string]string{
		"platform-secrets/data/prt-iori/d5-lease-signing-seed/v1":       `"create", "read"`,
		"platform-secrets/data/prt-iori/d5-lease-signing-public/v1":     `"create", "read"`,
		"platform-secrets/metadata/prt-iori/d5-lease-signing-seed/v1":   `"read"`,
		"platform-secrets/metadata/prt-iori/d5-lease-signing-public/v1": `"read"`,
	})
	checkFoundationRole(t, additional[2:], "iori-d5-lease-signer", "prt-iori", "iori-openbao-binding-lease", map[string]string{
		"platform-secrets/data/prt-iori/d5-lease-signing-seed/v1": `"read"`,
	})
	audited := []string{"iori-d5-lease-key-initializer", "iori-d5-lease-signer", "bao-iori-cnpg-tenant-server"}
	for _, reader := range databaseV2MaterialReaders {
		audited = append(audited, reader.role.Name)
	}
	for _, name := range kindDatabaseTestRoles {
		audited = append(audited, "bao-"+name)
	}
	for _, role := range databaseV2EndpointRoles {
		audited = append(audited, "bao-"+role.name)
	}
	for _, name := range kindCNPGNativeAuditTestRoles {
		audited = append(audited, "bao-"+name)
	}
	for i, request := range base {
		if request.Path == "sys/policies/acl/openbao-platform-role-writer" {
			checkDatabaseFoundationAuditRoleWriter(t, request, database[i])
			continue
		}
		if request.Path != "sys/policies/acl/openbao-platform-controller" {
			if !reflect.DeepEqual(database[i], request) {
				t.Errorf("database changed another foundation request at %s", request.Path)
			}
			continue
		}
		if database[i].Path != request.Path {
			t.Fatalf("missing database auditor policy at %s", request.Path)
		}
		var original, expanded map[string]string
		if err := json.Unmarshal(request.Data, &original); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(database[i].Data, &expanded); err != nil {
			t.Fatal(err)
		}
		remaining := expanded["policy"]
		for _, name := range audited {
			line := fmt.Sprintf("path %q { capabilities = [\"read\"] }\n", FoundationKubernetesRolePrefix+name)
			if !strings.Contains(remaining, line) {
				t.Errorf("database auditor cannot read %s", name)
			}
			remaining = strings.Replace(remaining, line, "", 1)
		}
		for _, path := range []string{hashPaths[0], hashPaths[1], "auth/k8s-kind/role/iori-database-audit", "auth/k8s-kind/role/iori-database-current-audit"} {
			line := fmt.Sprintf("path %q { capabilities = [\"read\"] }\n", path)
			if !strings.Contains(remaining, line) {
				t.Errorf("database auditor cannot read %s", path)
			}
			remaining = strings.Replace(remaining, line, "", 1)
		}
		for _, path := range []string{"sys/audit", "sys/config/auditing/request-headers/x-iori-database-effect-request"} {
			line := fmt.Sprintf("path %q { capabilities = [\"read\", \"sudo\"] }\n", path)
			if !strings.Contains(remaining, line) {
				t.Errorf("database auditor cannot read %s", path)
			}
			remaining = strings.Replace(remaining, line, "", 1)
		}
		if remaining != original["policy"] {
			t.Error("database auditor gained unexpected permissions")
		}
	}
	var checked []string
	for _, expected := range baoFoundationAuditRoles(databaseKindPKIProfile) {
		if slices.Contains(audited, expected.role.Name) && !expected.createIfAbsent {
			checked = append(checked, expected.role.Name)
		}
	}
	slices.Sort(checked)
	slices.Sort(audited)
	if !slices.Equal(checked, audited) {
		t.Fatalf("database role mappings audited read-only = %v, want %v", checked, audited)
	}
}

func checkDatabaseFoundationAuditRoleWriter(t *testing.T, base, database baoRequest) {
	t.Helper()
	policyPaths := func(request baoRequest) map[string]json.RawMessage {
		t.Helper()
		var policy map[string]string
		var document struct {
			Paths map[string]json.RawMessage `json:"path"`
		}
		if err := json.Unmarshal(request.Data, &policy); err != nil || len(policy) != 1 ||
			json.Unmarshal([]byte(policy["policy"]), &document) != nil {
			t.Fatal("could not decode the platform role writer ACL")
		}
		return document.Paths
	}
	rules := policyPaths(database)
	for _, role := range []struct{ name, namespace, actor, tokenType string }{
		{"iori-database-audit", "prt-iori", "iori-controller", "batch"},
		{"iori-database-current-audit", "prt-openbao", "openbao-platform-controller", "service"},
	} {
		path := "auth/k8s-kind/role/" + role.name
		var grant struct {
			Capabilities []string            `json:"capabilities"`
			Required     []string            `json:"required_parameters"`
			Allowed      map[string][]string `json:"allowed_parameters"`
		}
		want := map[string][]string{
			"bound_service_account_names": {role.actor}, "bound_service_account_namespaces": {role.namespace},
			"alias_name_source": {"serviceaccount_uid"}, "audience": {"iori://kind/" + role.name},
			"token_no_default_policy": {"true"}, "token_policies": {role.name},
			"token_ttl": {"3s"}, "token_max_ttl": {"3s"}, "token_type": {role.tokenType},
		}
		if role.tokenType == "service" {
			want["token_num_uses"], want["token_explicit_max_ttl"] = []string{"3"}, []string{"3s"}
		}
		var fields []string
		for key := range want {
			fields = append(fields, key)
		}
		slices.Sort(fields)
		if database.Path != base.Path || json.Unmarshal(rules[path], &grant) != nil ||
			!slices.Equal(grant.Capabilities, []string{"create"}) || !slices.Equal(grant.Required, fields) || !reflect.DeepEqual(grant.Allowed, want) {
			t.Fatal("the platform writer gained an unexpected audit role grant")
		}
		delete(rules, path)
	}
	if !reflect.DeepEqual(rules, policyPaths(base)) {
		t.Fatal("the platform writer gained additional permissions")
	}
}
