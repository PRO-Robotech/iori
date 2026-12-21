// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"net/http"
	"strings"
	"testing"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const migratorTestSource = "db-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func databaseMigratorTestBinding() *iamv1.AccessBinding {
	binding := teamGrantTestBinding()
	binding.RoleId = ProjectGrantDatabaseMigratorRole
	binding.GetTarget().GetResources().Resources = []*iamv1.ResourceRef{{Type: projectDatabaseTargetType, Id: migratorTestSource}}
	return binding
}

func TestDatabaseMigratorReadProjectsOnlyDirectExactHumanGrants(t *testing.T) {
	valid := databaseMigratorTestBinding()
	target := ProjectDatabaseMigratorTarget{
		ProjectObserverTarget: ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv},
		SourceID:              migratorTestSource,
	}
	project := projectCreateTestProject
	bindingID := grantReadTestBinding
	grant, err := ProjectGrantDetails(valid, project, bindingID)
	if err != nil || grant.RoleID != "rolf47c660b086aaf3a4" || !(ProjectGrantAccounts{}).Allows(grant) ||
		!target.MatchesBinding(grant, projectCreateTestSubject) {
		t.Fatalf("database migrator grant rejected: %+v, %v", grant, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*iamv1.AccessBinding)
	}{
		{"wrong role", func(b *iamv1.AccessBinding) { b.RoleId = workloadUseRole }},
		{"wrong scope", func(b *iamv1.AccessBinding) { b.ScopeId = "prj00000000000000003" }},
		{"multi target", func(b *iamv1.AccessBinding) {
			resources := b.GetTarget().GetResources()
			resources.Resources = append(resources.Resources, &iamv1.ResourceRef{Type: projectDatabaseTargetType, Id: "db-" + strings.Repeat("b", 64)})
		}},
		{"multi subject", func(b *iamv1.AccessBinding) { b.Subjects = append(b.Subjects, b.Subjects[0]) }},
		{"non-human", func(b *iamv1.AccessBinding) {
			b.Subjects[0] = &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: "sva00000000000000003"}
			b.SubjectType, b.SubjectId = "", ""
		}},
		{"delegated", func(b *iamv1.AccessBinding) { b.DelegationId = "gdl00000000000000002" }},
		{"invalid source", func(b *iamv1.AccessBinding) { b.GetTarget().GetResources().Resources[0].Id = "notes-db" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := databaseMigratorTestBinding()
			tc.change(binding)
			if got, err := ProjectGrantDetails(binding, project, bindingID); err == nil || (ProjectGrantAccounts{}).Allows(got) {
				t.Fatalf("unexpected readable binding: %+v, %v", got, err)
			}
		})
	}
}

func TestDatabaseMigratorRevokeRequiresExactActiveBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*iamv1.AccessBinding)
	}{
		{"different source", func(b *iamv1.AccessBinding) {
			b.GetTarget().GetResources().Resources[0].Id = "db-" + strings.Repeat("b", 64)
		}},
		{"different author", func(b *iamv1.AccessBinding) { b.GrantedByUserId = "usr00000000000000003" }},
		{"pending", func(b *iamv1.AccessBinding) { b.Status = iamv1.AccessBinding_PENDING }},
		{"protected", func(b *iamv1.AccessBinding) { b.DeletionProtection = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := databaseMigratorTestBinding()
			tc.change(binding)
			raw := federationTestJSON(t, binding)
			client := teamGrantTestCatalog(t, projectCreateTestProject, projectCreateTestAccount, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != teamGrantTestBindingURL {
					t.Errorf("unexpected Kaname request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write(raw)
			})
			primary := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("ineligible binding triggered an Iori request: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			})
			target := ProjectDatabaseMigratorTarget{
				ProjectObserverTarget: ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv},
				SourceID:              migratorTestSource,
			}
			ticket, err := client.StartTeamProjectDatabaseMigratorGrantRevoke(t.Context(), primary, projectCreateTestSubject,
				projectCreateTestAccount, projectCreateTestProject, grantReadTestBinding, target)
			if ExitCode(err) != 2 || ticket != (KanameProjectGrantTicket{}) {
				t.Fatalf("ineligible revoke returned %+v, %v", ticket, err)
			}
		})
	}
	t.Run("database binding requires scoped command", func(t *testing.T) {
		raw := federationTestJSON(t, databaseMigratorTestBinding())
		client := teamGrantTestCatalog(t, projectCreateTestProject, projectCreateTestAccount, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != teamGrantTestBindingURL {
				t.Errorf("unexpected Kaname request: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(raw)
		})
		_, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
		if ExitCode(err) != 2 || !strings.Contains(err.Error(), "--database") {
			t.Fatalf("incorrect guidance for database binding in ordinary revoke: %v", err)
		}
	})
}
