// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	grantReadTestBinding = "acb00000000000000001"
	grantReadTestUser    = "usr00000000000000001"
	grantReadTestService = "sva00000000000000001"
	grantReadTestApp     = "iap-0123456789abcdefg"
	grantReadTestEnv     = "ien-0123456789abcdefg"
)

func projectReadTestBinding(role string, subject iamv1.SubjectType, targets ...*iamv1.ResourceRef) *iamv1.AccessBinding {
	binding := &iamv1.AccessBinding{
		Id: grantReadTestBinding, ScopeType: projectScope, ScopeId: projectCreateTestProject,
		RoleId: role, Status: iamv1.AccessBinding_ACTIVE, GrantedByUserId: grantReadTestUser,
		Subjects: []*iamv1.Subject{{Type: subject, Id: grantReadTestUser}},
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{
			Resources: &iamv1.AccessTargetResources{Resources: targets},
		}},
	}
	binding.SubjectType = "user"
	binding.SubjectId = grantReadTestUser
	if subject == iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT {
		binding.SubjectType = "service_account"
		binding.SubjectId = grantReadTestService
		binding.Subjects[0].Id = grantReadTestService
	}
	return binding
}

func TestGetKanameProjectGrantReadsTheKnownBinding(t *testing.T) {
	binding := projectReadTestBinding(ProjectGrantOperatorRole, iamv1.SubjectType_SUBJECT_TYPE_USER,
		&iamv1.ResourceRef{Type: "iori.application", Id: grantReadTestApp},
		&iamv1.ResourceRef{Type: "iori.environment", Id: grantReadTestEnv})
	binding.Status = iamv1.AccessBinding_REVOKED
	binding.RevokedAt = timestamppb.New(time.Unix(1700000000, 0))
	binding.Labels = map[string]string{"identity": "private@example.invalid"}
	raw := federationTestJSON(t, binding)
	var reads atomic.Int32
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != projectBindingPath+"/"+grantReadTestBinding ||
			r.Header.Get("Origin") != "https://"+r.Host || r.ContentLength != 0 ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Accept") != "application/json" {
			t.Error("expected only the exact, bodyless, authenticated binding GET")
		}
		_, _ = w.Write(raw)
	})
	got, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	if err != nil || reads.Load() != 1 || got.Status != "REVOKED" || got.TargetType != "resources" ||
		got.BindingID != grantReadTestBinding || got.ProjectID != projectCreateTestProject || got.RoleID != ProjectGrantOperatorRole ||
		got.SubjectType != "user" || got.SubjectID != grantReadTestUser || len(got.Targets) != 2 ||
		got.Targets[0] != (KanameProjectGrantTarget{Type: "iori.application", ID: grantReadTestApp}) ||
		got.Targets[1] != (KanameProjectGrantTarget{Type: "iori.environment", ID: grantReadTestEnv}) {
		t.Fatalf("unexpected grant from %d reads: %+v, %v", reads.Load(), got, err)
	}
}

func TestGetKanameProjectGrantRejectsInvalidInputBeforeRequest(t *testing.T) {
	client := newProjectCreateTestClient(t, "user:usr00000000000000002", func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid input or foreign registration credential reached Kaname")
	})
	for _, tc := range []struct {
		subject, projectID, bindingID string
		code                          int
	}{
		{projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding + "/../private", 2},
		{projectCreateTestSubject, "", grantReadTestBinding, 2},
		{"serviceAccount:" + grantReadTestUser, projectCreateTestProject, grantReadTestBinding, 2},
		{projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding, 3},
	} {
		got, err := client.GetKanameProjectGrant(t.Context(), tc.subject, tc.projectID, tc.bindingID)
		if got.BindingID != "" || ExitCode(err) != tc.code {
			t.Fatalf("unverified input returned %+v, %v", got, err)
		}
	}
}

func TestGetKanameProjectGrantEnforcesWireResponse(t *testing.T) {
	binding := projectReadTestBinding(ProjectGrantViewerRole, iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT,
		&iamv1.ResourceRef{Type: projectScope, Id: projectCreateTestProject})
	raw := string(federationTestJSON(t, binding))
	prefix := strings.TrimSuffix(raw, "}")
	for _, tc := range []struct {
		name, contentType, body, location string
		status, code                      int
	}{
		{"denied", "application/json", `{"message":"private-http-error"}`, "", http.StatusForbidden, 4},
		{"redirect", "application/json", "", "/private-redirect", http.StatusTemporaryRedirect, 1},
		{"html", "text/html", "<h1>private html</h1>", "", http.StatusOK, 1},
		{"oversized", "application/json", raw + strings.Repeat(" ", projectReadLimit), "", http.StatusOK, 1},
		{"unknown field", "application/json", prefix + `,"email":"private@example.invalid"}`, "", http.StatusOK, 1},
		{"duplicate key", "application/json", prefix + `,"id":"` + grantReadTestBinding + `"}`, "", http.StatusOK, 1},
		{"malformed json", "application/json", prefix, "", http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.URL.Path != projectBindingPath+"/"+grantReadTestBinding {
					t.Error("unexpected grant request")
				}
				w.Header().Set("Content-Type", tc.contentType)
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			got, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
			if err == nil || ExitCode(err) != tc.code || got.BindingID != "" || reads.Load() != 1 ||
				strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected response from %d reads: %+v, %v", reads.Load(), got, err)
			}
		})
	}
}

func TestProjectGrantAccountsRestrictServiceAccountRecipients(t *testing.T) {
	accounts := ProjectGrantAccounts{ReaderID: grantReadTestService, ControllerID: "sva00000000000000002"}
	for _, test := range []struct {
		role, recipient string
		allowed         bool
	}{
		{ProjectGrantViewerRole, accounts.ReaderID, true},
		{ProjectGrantViewerRole, accounts.ControllerID, true},
		{ProjectGrantControllerRole, accounts.ControllerID, true},
		{ProjectGrantControllerRole, accounts.ReaderID, false},
		{ProjectGrantViewerRole, "sva00000000000000003", false},
		{ProjectGrantControllerRole, "sva00000000000000003", false},
	} {
		grant := KanameProjectGrantDetails{RoleID: test.role, SubjectType: "service_account", SubjectID: test.recipient}
		if accounts.Allows(grant) != test.allowed || (ProjectGrantAccounts{}).Allows(grant) {
			t.Fatalf("incorrect installed recipient for %+v", test)
		}
	}
	binding := projectReadTestBinding(ProjectGrantViewerRole, iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT,
		&iamv1.ResourceRef{Type: projectScope, Id: projectCreateTestProject})
	raw := federationTestJSON(t, binding)
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(raw)
	})
	client.grantAccounts = ProjectGrantAccounts{ReaderID: "sva00000000000000003", ControllerID: accounts.ControllerID}
	if got, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, binding.Id); err == nil || got.SubjectID != "" {
		t.Fatal("foreign project viewer exposed by exact binding read")
	}
	client.grantAccounts = accounts
	if got, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, binding.Id); err != nil || got.SubjectID != accounts.ReaderID {
		t.Fatalf("installed project reader unavailable: %v", err)
	}
}

func TestProjectGrantDetailsAcceptsTheWriterRoleShapes(t *testing.T) {
	user, service := iamv1.SubjectType_SUBJECT_TYPE_USER, iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT
	project := &iamv1.ResourceRef{Type: projectScope, Id: projectCreateTestProject}
	app := &iamv1.ResourceRef{Type: "iori.application", Id: grantReadTestApp}
	env := &iamv1.ResourceRef{Type: "iori.environment", Id: grantReadTestEnv}
	for _, tc := range []struct {
		name, role string
		subject    iamv1.SubjectType
		targets    []*iamv1.ResourceRef
	}{
		{"viewer", ProjectGrantViewerRole, service, []*iamv1.ResourceRef{project}},
		{"controller", ProjectGrantControllerRole, service, []*iamv1.ResourceRef{env}},
		{"app operator", ProjectGrantOperatorRole, user, []*iamv1.ResourceRef{app, env}},
		{"reversed target order", ProjectGrantOperatorRole, user, []*iamv1.ResourceRef{env, app}},
		{"env operator", ProjectGrantOperatorRole, user, []*iamv1.ResourceRef{env}},
		{"image user", ProjectGrantImageUserRole, user, []*iamv1.ResourceRef{app}},
		{"image publisher", ProjectGrantImagePublisherRole, user, []*iamv1.ResourceRef{app}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := projectReadTestBinding(tc.role, tc.subject, tc.targets...)
			binding.SubjectType, binding.SubjectId = "", ""
			for _, status := range []iamv1.AccessBinding_Status{iamv1.AccessBinding_ACTIVE, iamv1.AccessBinding_PENDING, iamv1.AccessBinding_REVOKED} {
				binding.Status = status
				details, err := ProjectGrantDetails(binding, projectCreateTestProject, grantReadTestBinding)
				if err != nil || details.Status != status.String() || details.RoleID != tc.role ||
					details.SubjectID != binding.Subjects[0].GetId() || len(details.Targets) != len(tc.targets) {
					t.Fatalf("writer's grant did not verify: %+v, %v", details, err)
				}
			}
		})
	}
}

func TestProjectGrantDetailsRequiresAOnePersonNavigationGrant(t *testing.T) {
	accounts := ProjectGrantAccounts{}
	binding := teamGrantTestBinding()
	grant, err := ProjectGrantDetails(binding, projectCreateTestProject, grantReadTestBinding)
	if err != nil || !accounts.Allows(grant) {
		t.Fatalf("exact team project binding could not be read: %+v, %v", grant, err)
	}
	for _, tc := range []struct {
		name  string
		alter func(*iamv1.AccessBinding)
	}{
		{"self grant", func(b *iamv1.AccessBinding) { b.GrantedByUserId = teamGrantTestRecipient }},
		{"noncanonical author", func(b *iamv1.AccessBinding) { b.GrantedByUserId = "unknown" }},
		{"access labels", func(b *iamv1.AccessBinding) { b.AccessLabels = map[string]string{"owner": "other"} }},
		{"additional target", func(b *iamv1.AccessBinding) {
			b.Target.GetResources().Resources = append(b.Target.GetResources().Resources, &iamv1.ResourceRef{Type: "iori.environment", Id: grantReadTestEnv})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := teamGrantTestBinding()
			tc.alter(b)
			if grant, err := ProjectGrantDetails(b, projectCreateTestProject, grantReadTestBinding); err == nil || accounts.Allows(grant) {
				t.Fatalf("binding outside the team shape was displayed: %+v, %v", grant, err)
			}
		})
	}
}

func TestProjectGrantDetailsRejectsOutOfScopeBindings(t *testing.T) {
	user, service := iamv1.SubjectType_SUBJECT_TYPE_USER, iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT
	app := &iamv1.ResourceRef{Type: "iori.application", Id: grantReadTestApp}
	env := &iamv1.ResourceRef{Type: "iori.environment", Id: grantReadTestEnv}
	setTargets := func(targets ...*iamv1.ResourceRef) func(*iamv1.AccessBinding) {
		return func(b *iamv1.AccessBinding) { b.Target.GetResources().Resources = targets }
	}
	for _, tc := range []struct {
		name  string
		alter func(*iamv1.AccessBinding)
	}{
		{"wrong binding", func(b *iamv1.AccessBinding) { b.Id = "acb00000000000000002" }},
		{"wrong scope type", func(b *iamv1.AccessBinding) { b.ScopeType = "iam.account" }},
		{"wrong scope ID", func(b *iamv1.AccessBinding) { b.ScopeId = "prj00000000000000002" }},
		{"system binding", func(b *iamv1.AccessBinding) { b.System = true }},
		{"system relation", func(b *iamv1.AccessBinding) { b.GrantedRelation = "viewer" }},
		{"expiring binding", func(b *iamv1.AccessBinding) { b.ExpiresAt = timestamppb.New(time.Unix(1700000000, 0)) }},
		{"unknown role", func(b *iamv1.AccessBinding) { b.RoleId = "rol00000000000000002" }},
		{"role and target mismatch", func(b *iamv1.AccessBinding) { b.RoleId = ProjectGrantImagePublisherRole }},
		{"missing status", func(b *iamv1.AccessBinding) { b.Status = iamv1.AccessBinding_STATUS_UNSPECIFIED }},
		{"unknown status", func(b *iamv1.AccessBinding) { b.Status = 99 }},
		{"missing canonical recipient", func(b *iamv1.AccessBinding) { b.Subjects = nil }},
		{"multiple recipients", func(b *iamv1.AccessBinding) { b.Subjects = append(b.Subjects, b.Subjects[0]) }},
		{"group", func(b *iamv1.AccessBinding) {
			b.Subjects[0] = &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_GROUP, Id: "grp00000000000000001"}
			b.SubjectType, b.SubjectId = "group", b.Subjects[0].Id
		}},
		{"wrong recipient kind for role", func(b *iamv1.AccessBinding) {
			b.Subjects[0] = &iamv1.Subject{Type: service, Id: grantReadTestService}
			b.SubjectType, b.SubjectId = "service_account", grantReadTestService
		}},
		{"non-canonical recipient", func(b *iamv1.AccessBinding) { b.Subjects[0] = &iamv1.Subject{Type: user, Id: "private"} }},
		{"incomplete legacy pair", func(b *iamv1.AccessBinding) { b.SubjectId = "" }},
		{"different legacy recipient", func(b *iamv1.AccessBinding) { b.SubjectId = "usr00000000000000002" }},
		{"different legacy kind", func(b *iamv1.AccessBinding) { b.SubjectType = "service_account" }},
		{"different author", func(b *iamv1.AccessBinding) { b.GrantedByUserId = "usr00000000000000002" }},
		{"missing author", func(b *iamv1.AccessBinding) { b.GrantedByUserId = "" }},
		{"all in scope", func(b *iamv1.AccessBinding) {
			b.Target.Target = &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}
		}},
		{"null target", func(b *iamv1.AccessBinding) { b.Target = nil }},
		{"empty targets", setTargets()},
		{"duplicates", setTargets(env, env)},
		{"more than two targets", setTargets(app, env, app)},
		{"missing environment", setTargets(app)},
		{"wrong application ID", setTargets(&iamv1.ResourceRef{Type: "iori.application", Id: grantReadTestEnv}, env)},
		{"wrong environment ID", setTargets(&iamv1.ResourceRef{Type: "iori.environment", Id: grantReadTestApp})},
		{"extra IAM target", setTargets(&iamv1.ResourceRef{Type: projectScope, Id: projectCreateTestProject}, env)},
		{"unrelated Iori target", setTargets(&iamv1.ResourceRef{Type: "iori.database", Id: "private"})},
		{"viewer on a foreign project", func(b *iamv1.AccessBinding) {
			b.RoleId = ProjectGrantViewerRole
			b.Subjects[0] = &iamv1.Subject{Type: service, Id: grantReadTestService}
			b.SubjectType, b.SubjectId = "service_account", grantReadTestService
			setTargets(&iamv1.ResourceRef{Type: projectScope, Id: "prj00000000000000002"})(b)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := projectReadTestBinding(ProjectGrantOperatorRole, user, app, env)
			tc.alter(binding)
			details, err := ProjectGrantDetails(binding, projectCreateTestProject, grantReadTestBinding)
			if err == nil || ExitCode(err) != 1 || details.BindingID != "" || details.SubjectID != "" || len(details.Targets) != 0 {
				t.Fatalf("binding outside the Iori grant shapes was displayed: %+v, %v", details, err)
			}
		})
	}
}
