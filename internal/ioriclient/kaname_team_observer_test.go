// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	otherObserverApp = "iap-00000000000000000"
	otherObserverEnv = "ien-00000000000000000"
)

func TestTeamProjectObserverGrantChecksBothConfirmedOwnersBeforeWriting(t *testing.T) {
	candidate := ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv}
	memberJSON := federationTestJSON(t, &iamv1.ListMembershipsResponse{Memberships: []*iamv1.Membership{teamGrantTestMembershipRow()}})
	binding := observerTestBinding(false)
	result := teamGrantTestOperation(t, false, true)
	result.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
	resultJSON := federationTestJSON(t, result)

	for _, tc := range []struct {
		name        string
		change      func(app, env *string)
		credential  string
		memberState string
		want        int
		wantReads   int32
	}{
		{name: "exact metadata-only pair", wantReads: 2},
		{name: "exact full pair", change: func(_ *string, env *string) {
			*env = strings.TrimSuffix(*env, `,"specState":"restricted"}`) + `,"specState":"absent","writePrecondition":"` + testBase + `"}`
		}, wantReads: 2},
		{name: "application pending", change: alterObserverResponse(true, "confirmed", "pending"), want: 2, wantReads: 1},
		{name: "application account", change: alterObserverResponse(true, projectCreateTestAccount, "acc00000000000000003"), want: 2, wantReads: 1},
		{name: "application project", change: alterObserverResponse(true, projectCreateTestProject, "prj00000000000000003"), want: 2, wantReads: 1},
		{name: "application ID", change: alterObserverResponse(true, testApp, otherObserverApp), want: 1, wantReads: 1},
		{name: "environment pending", change: func(_ *string, env *string) {
			*env = strings.Split(strings.Replace(*env, "confirmed", "pending", 1), `,"specState":`)[0] + "}"
		}, want: 2, wantReads: 2},
		{name: "environment account", change: alterObserverResponse(false, projectCreateTestAccount, "acc00000000000000003"), want: 2, wantReads: 2},
		{name: "environment project", change: alterObserverResponse(false, projectCreateTestProject, "prj00000000000000003"), want: 2, wantReads: 2},
		{name: "environment application", change: alterObserverResponse(false, testApp, otherObserverApp), want: 2, wantReads: 2},
		{name: "environment ID", change: alterObserverResponse(false, testEnv, otherObserverEnv), want: 1, wantReads: 2},
		{name: "unknown spec state", change: alterObserverResponse(false, "restricted", "unexpected"), want: 1, wantReads: 2},
		{name: "restricted with write precondition", change: alterObserverResponse(false, `"specState":"restricted"`,
			`"specState":"restricted","writePrecondition":"`+testBase+`"`), want: 1, wantReads: 2},
		{name: "restricted with current field", change: alterObserverResponse(false, `"specState":"restricted"`,
			`"specState":"restricted","current":null`), want: 1, wantReads: 2},
		{name: "restricted with database targets", change: alterObserverResponse(false, `"specState":"restricted"`,
			`"specState":"restricted","databaseOrderTargets":[]`), want: 1, wantReads: 2},
		{name: "different human", credential: "user:" + teamGrantTestRecipient, want: 3},
		{name: "pending member", memberState: "PENDING", want: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, writes atomic.Int32
			app := fmt.Sprintf(`{"id":%q,"accountId":%q,"projectId":%q,"name":"demo","registration":"confirmed","createdAt":"2026-11-28T00:00:00Z"}`, testApp, projectCreateTestAccount, projectCreateTestProject)
			env := fmt.Sprintf(`{"environment":{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"demo","registration":"confirmed","createdAt":"2026-11-28T00:00:00Z"},"specState":"restricted"}`, testEnv, projectCreateTestAccount, projectCreateTestProject, testApp)
			if tc.change != nil {
				tc.change(&app, &env)
			}
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+testBearer {
					t.Error("observer preflight did not use an exact authenticated read")
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.RequestURI() {
				case applicationListPath + "/" + testApp:
					_, _ = io.WriteString(w, app)
				case envPath:
					_, _ = io.WriteString(w, env)
				default:
					t.Error("unexpected observer preflight endpoint")
				}
			})
			client.credentials = func(context.Context) (Credential, error) {
				subject := projectCreateTestSubject
				if tc.credential != "" {
					subject = tc.credential
				}
				return Credential{SubjectID: subject, Bearer: testBearer, ClientID: "test-client"}, nil
			}
			kaname := teamGrantTestCatalog(t, projectCreateTestProject, projectCreateTestAccount, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET " + teamGrantTestMemberURL:
					membership := string(memberJSON)
					if tc.memberState != "" {
						membership = strings.Replace(membership, "ACTIVE", tc.memberState, 1)
					}
					_, _ = io.WriteString(w, membership)
				case "POST " + projectBindingPath:
					writes.Add(1)
					var body iamv1.CreateAccessBindingRequest
					raw, err := io.ReadAll(r.Body)
					want := &iamv1.CreateAccessBindingRequest{
						ScopeType: projectScope, ScopeId: projectCreateTestProject, RoleId: ProjectGrantObserverRole,
					}
					want.Subjects, want.Target = binding.GetSubjects(), binding.GetTarget()
					if reads.Load() != 2 || err != nil || protojson.Unmarshal(raw, &body) != nil || !proto.Equal(&body, want) {
						t.Errorf("unverified observer grant reached Kaname: %s", raw)
					}
					_, _ = w.Write(resultJSON)
				case "GET " + projectCreateTestRead:
					_, _ = w.Write(resultJSON)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
			})
			ticket, err := kaname.StartTeamProjectObserverGrant(t.Context(), client, projectCreateTestSubject,
				projectCreateTestAccount, projectCreateTestProject, teamGrantTestRecipient, candidate)
			if ExitCode(err) != tc.want || reads.Load() != tc.wantReads {
				t.Fatalf("exit %d, %d catalog reads: %v", ExitCode(err), reads.Load(), err)
			}
			if tc.want != 0 {
				if writes.Load() != 0 {
					t.Fatal("rejected observer request wrote a binding")
				}
				return
			}
			if done, err := kaname.PollTeamProjectObserverGrant(t.Context(), projectCreateTestSubject,
				projectCreateTestProject, teamGrantTestRecipient, candidate, ticket); !done || err != nil || writes.Load() != 1 {
				t.Fatalf("exact observer grant returned %v, %v from %d writes", done, err, writes.Load())
			}
		})
	}
}

func TestTeamProjectObserverGrantRejectsForeignReceipts(t *testing.T) {
	candidate := ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv}
	for _, tc := range []struct {
		name  string
		alter func(*operation.Operation, *iamv1.AccessBinding)
	}{
		{"another application", func(_ *operation.Operation, b *iamv1.AccessBinding) {
			b.Target.GetResources().Resources[0].Id = otherObserverApp
		}},
		{"another environment", func(_ *operation.Operation, b *iamv1.AccessBinding) {
			b.Target.GetResources().Resources[1].Id = otherObserverEnv
		}},
		{"another project", func(_ *operation.Operation, b *iamv1.AccessBinding) { b.ScopeId = "prj00000000000000003" }},
		{"another recipient", func(_ *operation.Operation, b *iamv1.AccessBinding) {
			b.SubjectId = "usr00000000000000023"
			b.Subjects[0].Id = b.SubjectId
		}},
		{"another operation principal", func(op *operation.Operation, _ *iamv1.AccessBinding) {
			op.PrincipalId, op.CreatedBy = teamGrantTestRecipient, teamGrantTestRecipient
		}},
		{"another binding author", func(_ *operation.Operation, b *iamv1.AccessBinding) { b.GrantedByUserId = "usr00000000000000023" }},
		{"another role", func(_ *operation.Operation, b *iamv1.AccessBinding) { b.RoleId = ProjectGrantOperatorRole }},
		{"deletion protection", func(_ *operation.Operation, b *iamv1.AccessBinding) { b.DeletionProtection = true }},
		{"duplicate targets", func(_ *operation.Operation, b *iamv1.AccessBinding) {
			b.Target.GetResources().Resources[1] = b.Target.GetResources().Resources[0]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := observerTestBinding(false)
			result := teamGrantTestOperation(t, false, true)
			tc.alter(result, binding)
			result.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
			raw := federationTestJSON(t, result)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != projectCreateTestRead {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				_, _ = w.Write(raw)
			})
			if done, err := client.PollTeamProjectObserverGrant(t.Context(), projectCreateTestSubject,
				projectCreateTestProject, teamGrantTestRecipient, candidate, teamGrantTestTicket()); done || ExitCode(err) != 1 {
				t.Fatalf("foreign receipt returned %v, %v", done, err)
			}
		})
	}
}

func TestTeamProjectObserverGrantRevokePinsThePreviouslyReadBinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*iamv1.AccessBinding)
	}{
		{"same pair reversed", func(b *iamv1.AccessBinding) {
			pair := b.Target.GetResources().Resources
			pair[0], pair[1] = pair[1], pair[0]
		}},
		{"different environment", func(b *iamv1.AccessBinding) { b.Target.GetResources().Resources[1].Id = otherObserverEnv }},
		{"different author", func(b *iamv1.AccessBinding) { b.GrantedByUserId = "usr00000000000000023" }},
		{"deletion protection", func(b *iamv1.AccessBinding) { b.DeletionProtection = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := federationTestJSON(t, observerTestBinding(false))
			pending := federationTestJSON(t, teamGrantTestOperation(t, true, false))
			revoked := observerTestBinding(true)
			tc.edit(revoked)
			op := teamGrantTestOperation(t, true, true)
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, revoked)}
			completed := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET " + teamGrantTestBindingURL:
					_, _ = w.Write(active)
				case "POST " + teamGrantTestBindingURL + ":revoke":
					_, _ = w.Write(pending)
				case "GET " + projectCreateTestRead:
					_, _ = w.Write(completed)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
			})
			ticket, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
			if err != nil || ticket.ObserverRevocation == "" || ticket.OperationID != projectCreateTestOp {
				t.Fatalf("observer revoke did not pin the target: %v", err)
			}
			done, err := client.PollTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, ticket)
			if tc.name == "same pair reversed" {
				if !done || err != nil {
					t.Fatalf("exact observer revocation returned %v, %v", done, err)
				}
			} else if done || ExitCode(err) != 1 {
				t.Fatalf("foreign observer revocation returned %v, %v", done, err)
			}
		})
	}
}

func TestObserverGrantReadableWithOnlyTheExactPair(t *testing.T) {
	binding := observerTestBinding(false)
	binding.DeletionProtection = true
	details, err := ProjectGrantDetails(binding, projectCreateTestProject, grantReadTestBinding)
	if err != nil || !(ProjectGrantAccounts{}).Allows(details) {
		t.Fatalf("exact observer grant is unreadable: %v", err)
	}
	raw := federationTestJSON(t, binding)
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + teamGrantTestBindingURL:
			_, _ = w.Write(raw)
		case "GET /iam/v1/projects/" + projectCreateTestProject + "/ioriGrants":
			_ = json.NewEncoder(w).Encode(KanameProjectGrantList{Grants: []KanameProjectGrantDetails{details}})
		default:
			t.Error("unexpected read")
		}
	})
	got, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	target := ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv}
	if err != nil || !target.MatchesBinding(got, projectCreateTestSubject) {
		t.Fatalf("observer grant get returned %+v, %v", got, err)
	}
	list, err := client.ListKanameProjectGrants(t.Context(), projectCreateTestSubject, projectCreateTestProject)
	if err != nil || len(list) != 1 || list[0].RoleID != ProjectGrantObserverRole || list[0].observerTarget() != target {
		t.Fatalf("observer grant list returned %+v, %v", list, err)
	}
	ticket, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	if ticket != (KanameProjectGrantTicket{}) || ExitCode(err) != 2 {
		t.Fatalf("protected observer grant was eligible for revoke: %+v, %v", ticket, err)
	}
	for _, alter := range []func(*iamv1.AccessBinding){
		func(b *iamv1.AccessBinding) {
			b.Target.GetResources().Resources = b.Target.GetResources().Resources[:1]
		},
		func(b *iamv1.AccessBinding) { b.GrantedByUserId = b.Subjects[0].Id },
		func(b *iamv1.AccessBinding) { b.AccessLabels = map[string]string{"scope": "different"} },
		func(b *iamv1.AccessBinding) { b.Subjects = append(b.Subjects, b.Subjects[0]) },
		func(b *iamv1.AccessBinding) { b.Subjects[0].Type = iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT },
	} {
		malformed := observerTestBinding(false)
		alter(malformed)
		if got, err := ProjectGrantDetails(malformed, projectCreateTestProject, grantReadTestBinding); err == nil || (ProjectGrantAccounts{}).Allows(got) {
			t.Fatalf("accepted malformed observer: %+v", got)
		}
	}
}

func observerTestBinding(revoked bool) *iamv1.AccessBinding {
	binding := teamGrantTestBinding()
	if revoked {
		binding = teamGrantTestRevokedBinding()
	}
	target := ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv}
	binding.RoleId = ProjectGrantObserverRole
	binding.Target.GetResources().Resources = target.grant(projectCreateTestProject, teamGrantTestRecipient).Targets
	return binding
}

func alterObserverResponse(applyToApp bool, a, b string) func(app, env *string) {
	return func(app, env *string) {
		target := env
		if applyToApp {
			target = app
		}
		*target = strings.Replace(*target, a, b, 1)
	}
}
