// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	teamGrantTestRecipient  = "usr00000000000000002"
	teamGrantTestMembership = "mbr-0123456789abcdef0"
	teamGrantTestMemberURL  = "/iam/v1/accounts/" + projectCreateTestAccount + "/memberships"
	teamGrantTestBindingURL = projectBindingPath + "/" + grantReadTestBinding
)

func TestTeamProjectGrantChecksMemberAndPollsOriginalOperation(t *testing.T) {
	binding := teamGrantTestBinding()
	pending := teamGrantTestOperation(t, false, false)
	completed := teamGrantTestOperation(t, false, true)
	pendingJSON, completedJSON := federationTestJSON(t, pending), federationTestJSON(t, completed)
	bindingJSON := federationTestJSON(t, binding)
	membershipJSON := federationTestJSON(t, &iamv1.ListMembershipsResponse{Memberships: []*iamv1.Membership{teamGrantTestMembershipRow()}})
	var membershipReads, posts, polls atomic.Int32
	client := teamGrantTestCatalog(t, projectCreateTestProject, projectCreateTestAccount, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + teamGrantTestMemberURL:
			membershipReads.Add(1)
			want := `filter=userId%3D%22` + teamGrantTestRecipient + `%22&pageSize=2`
			if r.URL.RawQuery != want || r.Header.Get("Origin") != "" || r.ContentLength != 0 {
				t.Error("membership check did not use the exact account and user filter")
			}
			_, _ = w.Write(membershipJSON)
		case "POST " + projectBindingPath:
			posts.Add(1)
			want := &iamv1.CreateAccessBindingRequest{
				ScopeType: projectScope, ScopeId: projectCreateTestProject, RoleId: ProjectGrantViewerRole,
				Subjects: binding.GetSubjects(), Target: binding.GetTarget(),
			}
			var got iamv1.CreateAccessBindingRequest
			raw, err := io.ReadAll(r.Body)
			if membershipReads.Load() != 1 || r.Header.Get("Origin") != "https://"+r.Host || r.URL.RawQuery != "" ||
				err != nil || protojson.Unmarshal(raw, &got) != nil || !proto.Equal(&got, want) {
				t.Errorf("unexpected team grant request: %s", raw)
			}
			_, _ = w.Write(pendingJSON)
		case "GET " + projectCreateTestRead:
			if polls.Add(1) == 1 {
				_, _ = w.Write(pendingJSON)
			} else {
				_, _ = w.Write(completedJSON)
			}
		case "GET " + teamGrantTestBindingURL:
			_, _ = w.Write(bindingJSON)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	})
	wantTicket := teamGrantTestTicket()
	got, err := client.StartTeamProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestProject, teamGrantTestRecipient)
	if err != nil || got != wantTicket {
		t.Fatalf("unexpected start ticket: %+v, %v", got, err)
	}
	for _, want := range []bool{false, true} {
		done, err := client.PollTeamProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, teamGrantTestRecipient, wantTicket)
		if err != nil || done != want {
			t.Fatalf("unexpected poll state: %v, %v", done, err)
		}
	}
	grant, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	if err != nil || grant.SubjectID != teamGrantTestRecipient || grant.RoleID != ProjectGrantViewerRole || grant.Status != "ACTIVE" ||
		posts.Load() != 1 || polls.Load() != 2 || membershipReads.Load() != 1 {
		t.Fatalf("unexpected read %+v, %v (POSTs %d, polls %d, membership reads %d)", grant, err, posts.Load(), polls.Load(), membershipReads.Load())
	}
}

func TestTeamProjectGrantIsReadableWithOtherProjectGrants(t *testing.T) {
	team := KanameProjectGrantDetails{
		BindingID: "acb00000000000000002", ProjectID: projectCreateTestProject, RoleID: ProjectGrantViewerRole,
		SubjectType: "user", SubjectID: teamGrantTestRecipient, TargetType: "resources", Status: "ACTIVE",
		Targets: []KanameProjectGrantTarget{{Type: projectScope, ID: projectCreateTestProject}},
	}
	want := []KanameProjectGrantDetails{grantListTestGrant(), team}
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/iam/v1/projects/"+projectCreateTestProject+"/ioriGrants" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
		}
		_ = json.NewEncoder(w).Encode(KanameProjectGrantList{Grants: want})
	})
	got, err := client.ListKanameProjectGrants(t.Context(), projectCreateTestSubject, projectCreateTestProject)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("team grant list returned %+v, %v", got, err)
	}
}

func TestTeamProjectGrantRejectsAnUnverifiedProjectOrMembership(t *testing.T) {
	member := teamGrantTestMembershipRow()
	active := string(federationTestJSON(t, &iamv1.ListMembershipsResponse{Memberships: []*iamv1.Membership{member}}))
	duplicate := string(federationTestJSON(t, &iamv1.ListMembershipsResponse{Memberships: []*iamv1.Membership{member, member}}))
	for _, tc := range []struct {
		name, project, account, membership string
		status, code                       int
	}{
		{"foreign account", projectCreateTestProject, "acc00000000000000002", "", http.StatusOK, 1},
		{"missing project", "prj00000000000000002", projectCreateTestAccount, "", http.StatusOK, 5},
		{"absent membership", projectCreateTestProject, projectCreateTestAccount, `{}`, http.StatusOK, 4},
		{"pending membership", projectCreateTestProject, projectCreateTestAccount, strings.ReplaceAll(active, "ACTIVE", "PENDING"), http.StatusOK, 4},
		{"different account membership", projectCreateTestProject, projectCreateTestAccount, strings.ReplaceAll(active, projectCreateTestAccount, "acc00000000000000002"), http.StatusOK, 1},
		{"different user membership", projectCreateTestProject, projectCreateTestAccount, strings.ReplaceAll(active, teamGrantTestRecipient, projectCreateTestUser), http.StatusOK, 1},
		{"invalid membership ID", projectCreateTestProject, projectCreateTestAccount, strings.ReplaceAll(active, teamGrantTestMembership, "mbr0123456789abcdef0"), http.StatusOK, 1},
		{"duplicate membership", projectCreateTestProject, projectCreateTestAccount, duplicate, http.StatusOK, 1},
		{"additional page", projectCreateTestProject, projectCreateTestAccount, strings.TrimSuffix(active, "}") + `,"nextPageToken":"another-page"}`, http.StatusOK, 1},
		{"denied membership read", projectCreateTestProject, projectCreateTestAccount, active, http.StatusForbidden, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := teamGrantTestCatalog(t, tc.project, tc.account, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != teamGrantTestMemberURL || tc.membership == "" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.membership)
			})
			ticket, err := client.StartTeamProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestProject, teamGrantTestRecipient)
			if ticket != (KanameProjectGrantTicket{}) || ExitCode(err) != tc.code {
				t.Fatalf("unverified grant returned %+v, %v", ticket, err)
			}
		})
	}
}

func TestTeamProjectGrantRejectsInvalidRecipientBeforeRequest(t *testing.T) {
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(http.ResponseWriter, *http.Request) {
		t.Error("invalid input reached Kaname")
	})
	for _, recipient := range []string{"", projectCreateTestUser, grantReadTestService, "grp00000000000000001", teamGrantTestRecipient + `" OR userId="` + projectCreateTestUser} {
		ticket, err := client.StartTeamProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestProject, recipient)
		if ticket != (KanameProjectGrantTicket{}) || ExitCode(err) != 2 {
			t.Fatalf("invalid user returned %+v, %v", ticket, err)
		}
	}
}

func TestTeamProjectGrantRevokeKeepsItsReadAndPollTicket(t *testing.T) {
	pending := federationTestJSON(t, teamGrantTestOperation(t, true, false))
	completed := federationTestJSON(t, teamGrantTestOperation(t, true, true))
	activeBinding := federationTestJSON(t, teamGrantTestBinding())
	revokedBinding := federationTestJSON(t, teamGrantTestRevokedBinding())
	var bindingReads, posts, polls atomic.Int32
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + teamGrantTestBindingURL:
			if bindingReads.Add(1) == 1 {
				_, _ = w.Write(activeBinding)
			} else {
				_, _ = w.Write(revokedBinding)
			}
		case "POST " + teamGrantTestBindingURL + ":revoke":
			posts.Add(1)
			body, err := io.ReadAll(r.Body)
			if bindingReads.Load() != 1 || r.Header.Get("Origin") != "https://"+r.Host ||
				err != nil || string(body) != "{}" {
				t.Error("expected a soft revoke after the exact binding read")
			}
			_, _ = w.Write(pending)
		case "GET " + projectCreateTestRead:
			if polls.Add(1) == 1 {
				_, _ = w.Write(pending)
			} else {
				_, _ = w.Write(completed)
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ticket, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	if err != nil || ticket != teamGrantTestTicket() {
		t.Fatalf("unexpected start ticket: %+v, %v", ticket, err)
	}
	for _, want := range []bool{false, true} {
		done, err := client.PollTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, teamGrantTestTicket())
		if err != nil || done != want {
			t.Fatalf("unexpected poll state: %v, %v", done, err)
		}
	}
	read, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	if err != nil || read.Status != "REVOKED" || read.SubjectID != teamGrantTestRecipient ||
		posts.Load() != 1 || polls.Load() != 2 || bindingReads.Load() != 2 {
		t.Fatalf("unexpected read %+v, %v (POSTs %d, polls %d, binding reads %d)", read, err, posts.Load(), polls.Load(), bindingReads.Load())
	}
}

func TestTeamProjectGrantRevokeRefusesOtherBindings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*iamv1.AccessBinding)
	}{
		{"unrelated IAM role", func(b *iamv1.AccessBinding) { b.RoleId = "rol00000000000000001" }},
		{"different project", func(b *iamv1.AccessBinding) { b.ScopeId = "prj00000000000000002" }},
		{"another target", func(b *iamv1.AccessBinding) { b.Target.GetResources().Resources[0].Id = "prj00000000000000002" }},
		{"multiple subjects", func(b *iamv1.AccessBinding) { b.Subjects = append(b.Subjects, b.Subjects[0]) }},
		{"all in scope", func(b *iamv1.AccessBinding) {
			b.Target.Target = &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}
		}},
		{"deletion protection", func(b *iamv1.AccessBinding) { b.DeletionProtection = true }},
		{"revoked binding", func(b *iamv1.AccessBinding) { b.Status = iamv1.AccessBinding_REVOKED }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := teamGrantTestBinding()
			tc.alter(binding)
			raw := federationTestJSON(t, binding)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != teamGrantTestBindingURL {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				_, _ = w.Write(raw)
			})
			ticket, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
			if ticket != (KanameProjectGrantTicket{}) || ExitCode(err) != 2 {
				t.Fatalf("unverified binding returned %+v, %v", ticket, err)
			}
		})
	}
}

func TestTeamProjectGrantRevokeRetainsKnownBindingWhenTheReplyIsUncertain(t *testing.T) {
	active := federationTestJSON(t, teamGrantTestBinding())
	revoked := federationTestJSON(t, teamGrantTestRevokedBinding())
	var posts atomic.Int32
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + teamGrantTestBindingURL:
			if posts.Load() == 0 {
				_, _ = w.Write(active)
			} else {
				_, _ = w.Write(revoked)
			}
		case "POST " + teamGrantTestBindingURL + ":revoke":
			posts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
		}
	})
	ticket, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
	if !errors.Is(err, ErrAmbiguous) || ticket != (KanameProjectGrantTicket{BindingID: grantReadTestBinding}) {
		t.Fatalf("reply failure returned %+v, %v", ticket, err)
	}
	read, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, ticket.BindingID)
	if err != nil || read.Status != "REVOKED" || posts.Load() != 1 {
		t.Fatalf("recovery read returned %+v, %v after %d writes", read, err, posts.Load())
	}
}

func TestTeamProjectGrantPollVerifiesTypedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke bool
		alter  func(*testing.T, *operation.Operation)
		want   error
	}{
		{"wrong actor", false, func(_ *testing.T, op *operation.Operation) {
			op.PrincipalId, op.CreatedBy = teamGrantTestRecipient, teamGrantTestRecipient
		}, nil},
		{"wrong grant binding", false, func(t *testing.T, op *operation.Operation) {
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateAccessBindingMetadata{AccessBindingId: "acb00000000000000002"})
		}, nil},
		{"wrong grant recipient", false, func(t *testing.T, op *operation.Operation) {
			binding := teamGrantTestBinding()
			binding.Subjects[0].Id = "usr00000000000000003"
			binding.SubjectId = binding.Subjects[0].Id
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
		}, nil},
		{"existing grant", false, func(_ *testing.T, op *operation.Operation) {
			op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(codes.AlreadyExists)}}
		}, ErrProjectGrantConflict},
		{"wrong revoke metadata", true, func(t *testing.T, op *operation.Operation) {
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateAccessBindingMetadata{AccessBindingId: grantReadTestBinding})
		}, nil},
		{"wrong revoke reason", true, func(t *testing.T, op *operation.Operation) {
			binding := teamGrantTestRevokedBinding()
			binding.RevocationReason = iamv1.AccessBinding_REVOCATION_REASON_RESOURCE_UNREGISTERED.Enum()
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
		}, nil},
		{"wrong revoke actor", true, func(t *testing.T, op *operation.Operation) {
			binding := teamGrantTestRevokedBinding()
			binding.RevokedByUserId = teamGrantTestRecipient
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := teamGrantTestOperation(t, tc.revoke, true)
			tc.alter(t, op)
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != projectCreateTestRead {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				_, _ = w.Write(raw)
			})
			var done bool
			var err error
			if tc.revoke {
				done, err = client.PollTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, teamGrantTestTicket())
			} else {
				done, err = client.PollTeamProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, teamGrantTestRecipient, teamGrantTestTicket())
			}
			if done || err == nil || tc.want != nil && !errors.Is(err, tc.want) || tc.want == nil && ExitCode(err) != 1 {
				t.Fatalf("unverified operation result: %v, %v", done, err)
			}
		})
	}
}

func teamGrantTestCatalog(t *testing.T, projectID, accountID string, handle http.HandlerFunc) *ChildRegistrationClient {
	t.Helper()
	me := federationTestJSON(t, &iamv1.WhoAmIResponse{UserId: projectCreateTestUser, Subject: projectCreateTestSubject})
	projects := federationTestJSON(t, &iamv1.ListProjectsResponse{Projects: []*iamv1.Project{{
		Id: projectID, AccountId: accountID, Name: projectCreateTestName,
	}}})
	return workloadGrantTestKaname(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /iam/v1/me":
			_, _ = w.Write(me)
		case "GET /iam/v1/projects":
			if r.URL.RawQuery != "accountId="+projectCreateTestAccount+"&pageSize=25" {
				t.Error("project catalog did not scope the read to the account")
			}
			_, _ = w.Write(projects)
		default:
			handle(w, r)
		}
	})
}

func teamGrantTestMembershipRow() *iamv1.Membership {
	return &iamv1.Membership{
		Id: teamGrantTestMembership, AccountId: projectCreateTestAccount,
		UserId: teamGrantTestRecipient, State: iamv1.Membership_ACTIVE,
	}
}

func teamGrantTestBinding() *iamv1.AccessBinding {
	binding := projectReadTestBinding(ProjectGrantViewerRole, iamv1.SubjectType_SUBJECT_TYPE_USER,
		&iamv1.ResourceRef{Type: projectScope, Id: projectCreateTestProject})
	binding.Subjects[0].Id = teamGrantTestRecipient
	binding.SubjectId = teamGrantTestRecipient
	return binding
}

func teamGrantTestRevokedBinding() *iamv1.AccessBinding {
	binding := teamGrantTestBinding()
	binding.Status = iamv1.AccessBinding_REVOKED
	binding.RevokedAt = timestamppb.New(time.Unix(1700000000, 0))
	binding.RevokedByUserId = projectCreateTestUser
	binding.RevocationReason = iamv1.AccessBinding_REVOCATION_REASON_REVOKE.Enum()
	return binding
}

func teamGrantTestOperation(t *testing.T, revoke, done bool) *operation.Operation {
	t.Helper()
	op := &operation.Operation{
		Id: projectCreateTestOp, PrincipalType: "user", PrincipalId: projectCreateTestUser,
		CreatedBy: projectCreateTestUser, Done: done,
	}
	var binding *iamv1.AccessBinding
	if revoke {
		op.Metadata = projectCreateTestAny(t, &iamv1.RevokeAccessBindingMetadata{AccessBindingId: grantReadTestBinding})
		binding = teamGrantTestRevokedBinding()
	} else {
		op.Metadata = projectCreateTestAny(t, &iamv1.CreateAccessBindingMetadata{AccessBindingId: grantReadTestBinding})
		binding = teamGrantTestBinding()
	}
	if done {
		op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
	}
	return op
}

func teamGrantTestTicket() KanameProjectGrantTicket {
	return KanameProjectGrantTicket{OperationID: projectCreateTestOp, BindingID: grantReadTestBinding}
}
