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
	"iori-controller-database-provider-server",
	"iori-postgres-db-order-lease",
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
	got := roles(databaseKindPKIProfile)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("database roles = %v, want %v", got, want)
	}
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

func TestIoriDatabaseFoundationAddsOnlyLeaseKeyRoles(t *testing.T) {
	_, anchors := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	base, err := foundationPlan(anchors["root.crt"], unifiedKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	database, err := foundationPlan(anchors["root.crt"], databaseKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	if len(database) != len(base)+4 {
		t.Fatalf("database foundation added %d requests, want four", len(database)-len(base))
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
	audited := []string{"iori-d5-lease-key-initializer", "iori-d5-lease-signer"}
	for _, name := range kindDatabaseTestRoles {
		audited = append(audited, "bao-"+name)
	}
	for i, request := range base {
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
