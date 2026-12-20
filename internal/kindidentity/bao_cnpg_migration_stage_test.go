// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGMigrationStagePlatformRoleDoesNotReachOtherNamespaces(t *testing.T) {
	plan, err := PlanCNPGMigrationStageIssuer()
	if err != nil {
		t.Fatal(err)
	}
	var role map[string]string
	if json.Unmarshal(plan.RoleBody, &role) != nil ||
		role["bound_service_account_names"] != "openbao-platform-controller" ||
		role["bound_service_account_namespaces"] != "prt-openbao" ||
		role["audience"] != CNPGMigrationStageIssuerAudience || role["token_type"] != "service" ||
		role["token_no_default_policy"] != "true" || role["token_policies"] != CNPGMigrationStageIssuerRole {
		t.Fatal("unexpected native platform controller enrollment")
	}
	var write struct{ Policy string }
	if err := json.Unmarshal(plan.PolicyBody, &write); err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Path map[string]databaseEnrollmentACL
	}
	if err := json.Unmarshal([]byte(write.Policy), &policy); err != nil {
		t.Fatal(err)
	}
	suffix := dbordereffect.CNPGMigrationStageRolePrefix + "*"
	if len(policy.Path) != 3 || policy.Path["migration/sys/policies/acl/"+suffix].Allowed["cas"][0] != "-1" ||
		policy.Path["migration/auth/token/create/"+suffix].Allowed["num_uses"][0] != "1" ||
		policy.Path["migration/auth/token/roles/"+suffix].Allowed["token_explicit_max_ttl"][0] != "5s" {
		t.Fatal("platform policy escapes the migration namespace or one-use role")
	}
	name := dbordereffect.CNPGMigrationStageRolePrefix + strings.Repeat("a", 32)
	if !migrationStageControlPath(name, http.MethodPost, "auth/token/create/"+name) ||
		migrationStageControlPath(name, http.MethodPost, "auth/token/create/"+name+"-other") ||
		migrationStageControlPath(name, http.MethodGet, "db-migration/data/a") ||
		migrationStageControlPath(name, http.MethodDelete, "sys/policies/acl/"+name) {
		t.Fatal("login credential was offered for another native operation")
	}
}
