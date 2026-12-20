// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const operatorRevokeTestOp = "iop00000000000000012"

func TestTeamOperatorGrantRequiresExactExistingEnvironmentAndActiveMember(t *testing.T) {
	target := ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv}
	for _, tc := range []struct {
		name, envApp, listedProject, recipient string
		membership                             iamv1.Membership_State
		writeStatus, want                      int
		conflict                               bool
	}{
		{name: "exact environment"},
		{name: "different parent application", envApp: otherObserverApp, want: 2},
		{name: "project outside the account", listedProject: "prj00000000000000003", want: 5},
		{name: "self", recipient: projectCreateTestUser, want: 2},
		{name: "pending membership", membership: iamv1.Membership_PENDING, want: 4},
		{name: "absent membership", membership: -1, want: 4},
		{name: "native create deny", writeStatus: http.StatusForbidden, want: 4},
		{name: "native create conflict", writeStatus: http.StatusConflict, want: 6},
		{name: "asynchronous duplicate", conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, writes atomic.Int32
			member := teamGrantTestMembershipRow()
			memberships := []*iamv1.Membership{member}
			if tc.membership > 0 {
				member.State = tc.membership
			} else if tc.membership < 0 {
				memberships = nil
			}
			memberJSON := federationTestJSON(t, &iamv1.ListMembershipsResponse{Memberships: memberships})
			app := testApp
			if tc.envApp != "" {
				app = tc.envApp
			}
			primary := operatorGrantTestPrimary(t, app, &reads)
			binding := operatorGrantTestBinding(false)
			completed := operatorGrantTestOperation(t, binding, false)
			if tc.conflict {
				completed.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(codes.AlreadyExists), Message: "private foreign binding"}}
			}
			completedJSON := federationTestJSON(t, completed)
			project := projectCreateTestProject
			if tc.listedProject != "" {
				project = tc.listedProject
			}
			client := teamGrantTestCatalog(t, project, projectCreateTestAccount, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET " + teamGrantTestMemberURL:
					_, _ = w.Write(memberJSON)
				case "POST " + projectBindingPath:
					writes.Add(1)
					var got iamv1.CreateAccessBindingRequest
					want := &iamv1.CreateAccessBindingRequest{
						ScopeType: projectScope, ScopeId: projectCreateTestProject, RoleId: ProjectGrantOperatorRole,
						Subjects: binding.GetSubjects(), Target: binding.GetTarget(),
					}
					raw, err := io.ReadAll(r.Body)
					if reads.Load() != 2 || r.Header.Get("Origin") != "https://"+r.Host || err != nil ||
						protojson.Unmarshal(raw, &got) != nil || !proto.Equal(&got, want) {
						t.Errorf("unexpected operator grant request: %s", raw)
					}
					if tc.writeStatus != 0 {
						w.WriteHeader(tc.writeStatus)
						_, _ = io.WriteString(w, `{"message":"private foreign binding"}`)
						return
					}
					_, _ = w.Write(completedJSON)
				case "GET " + projectCreateTestRead:
					_, _ = w.Write(completedJSON)
				default:
					t.Errorf("unexpected Kaname request %s %s", r.Method, r.URL.RequestURI())
				}
			})
			recipient := teamGrantTestRecipient
			if tc.recipient != "" {
				recipient = tc.recipient
			}
			ticket, err := client.StartTeamProjectOperatorGrant(t.Context(), primary, projectCreateTestSubject,
				projectCreateTestAccount, projectCreateTestProject, recipient, target)
			if ExitCode(err) != tc.want || err != nil && strings.Contains(err.Error(), "private foreign binding") {
				t.Fatalf("start returned %+v, %v", ticket, err)
			}
			if tc.want != 0 {
				if (tc.writeStatus == 0) != (writes.Load() == 0) || ticket != (KanameProjectGrantTicket{}) ||
					errors.Is(err, ErrProjectGrantConflict) != tc.conflict {
					t.Fatalf("rejected grant returned %+v, %v with %d writes", ticket, err, writes.Load())
				}
				return
			}
			done, err := client.PollTeamProjectOperatorGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, recipient, testEnv, ticket)
			if tc.conflict {
				if done || !errors.Is(err, ErrProjectGrantConflict) ||
					strings.Contains(err.Error(), "private foreign binding") {
					t.Fatalf("duplicate grant returned %v, %v", done, err)
				}
				return
			}
			if !done || err != nil || writes.Load() != 1 {
				t.Fatalf("exact grant returned %v, %v with %d writes", done, err, writes.Load())
			}
		})
	}
}

func operatorGrantTestBinding(revoked bool) *iamv1.AccessBinding {
	binding := teamGrantTestBinding()
	if revoked {
		binding = teamGrantTestRevokedBinding()
	}
	binding.RoleId = ProjectGrantOperatorRole
	binding.GetTarget().GetResources().Resources = []*iamv1.ResourceRef{{Type: "iori.environment", Id: testEnv}}
	return binding
}

func operatorGrantTestOperation(t *testing.T, binding *iamv1.AccessBinding, revoked bool) *operation.Operation {
	t.Helper()
	op := teamGrantTestOperation(t, revoked, true)
	op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, binding)}
	if revoked {
		op.Id = operatorRevokeTestOp
	}
	return op
}

func operatorGrantTestPrimary(t *testing.T, envApp string, reads *atomic.Int32) *Client {
	t.Helper()
	primary := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + applicationListPath + "/" + testApp:
			fmt.Fprintf(w, `{"id":%q,"accountId":%q,"projectId":%q,"name":"demo","registration":"confirmed","createdAt":"2026-11-28T00:00:00Z"}`,
				testApp, projectCreateTestAccount, projectCreateTestProject)
		case "GET " + envPath:
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"demo","registration":"confirmed","createdAt":"2026-11-28T00:00:00Z"},"specState":"restricted"}`,
				testEnv, projectCreateTestAccount, projectCreateTestProject, envApp)
		default:
			t.Errorf("unexpected Iori preflight %s %s", r.Method, r.URL.RequestURI())
		}
	})
	primary.credentials = func(_ context.Context) (Credential, error) {
		return Credential{SubjectID: projectCreateTestSubject, Bearer: testBearer, ClientID: "test-client"}, nil
	}
	return primary
}

func TestTeamOperatorRevokeUsesOnlyAnExplicitGrantOfTheCurrentAuthor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		current  func(*iamv1.AccessBinding)
		receipt  func(*iamv1.AccessBinding)
		envApp   string
		deny     bool
		want     int
		wantPoll int
	}{
		{name: "exact earlier grant without create operation"},
		{name: "native revoke denies", deny: true, want: 4},
		{name: "mismatched app", envApp: otherObserverApp, want: 2},
		{name: "foreign author", current: func(b *iamv1.AccessBinding) { b.GrantedByUserId = "usr00000000000000003" }, want: 2},
		{name: "self from reservation", current: func(b *iamv1.AccessBinding) {
			b.Subjects[0].Id, b.SubjectId = projectCreateTestUser, projectCreateTestUser
			b.Labels = map[string]string{"iori.cli/purpose": "team-environment-operator"}
		}, want: 2},
		{name: "application target", current: func(b *iamv1.AccessBinding) {
			resources := b.GetTarget().GetResources()
			resources.Resources = append(resources.Resources, &iamv1.ResourceRef{Type: "iori.application", Id: testApp})
		}, want: 2},
		{name: "different environment", current: func(b *iamv1.AccessBinding) { b.GetTarget().GetResources().Resources[0].Id = otherObserverEnv }, want: 2},
		{name: "different project", current: func(b *iamv1.AccessBinding) { b.ScopeId = "prj00000000000000003" }, want: 2},
		{name: "service delegation", current: func(b *iamv1.AccessBinding) { b.DelegationId = "gdl00000000000000002" }, want: 2},
		{name: "system assignment", current: func(b *iamv1.AccessBinding) { b.System = true }, want: 2},
		{name: "protected binding", current: func(b *iamv1.AccessBinding) { b.DeletionProtection = true }, want: 2},
		{name: "service account", current: func(b *iamv1.AccessBinding) { b.Subjects[0].Type = iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT }, want: 2},
		{name: "wrong receipt target", receipt: func(b *iamv1.AccessBinding) { b.GetTarget().GetResources().Resources[0].Id = otherObserverEnv }, wantPoll: 1},
		{name: "wrong receipt revoker", receipt: func(b *iamv1.AccessBinding) { b.RevokedByUserId = teamGrantTestRecipient }, wantPoll: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live, revoked := operatorGrantTestBinding(false), operatorGrantTestBinding(true)
			if tc.current != nil {
				tc.current(live)
			}
			var reads, writes atomic.Int32
			envApp := testApp
			if tc.envApp != "" {
				envApp = tc.envApp
			}
			primary := operatorGrantTestPrimary(t, envApp, &reads)
			liveJSON, revokedJSON := federationTestJSON(t, live), federationTestJSON(t, revoked)
			if tc.receipt != nil {
				tc.receipt(revoked)
			}
			revocationJSON := federationTestJSON(t, operatorGrantTestOperation(t, revoked, true))
			client := teamGrantTestCatalog(t, projectCreateTestProject, projectCreateTestAccount, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET " + teamGrantTestBindingURL:
					if writes.Load() == 0 {
						_, _ = w.Write(liveJSON)
					} else {
						_, _ = w.Write(revokedJSON)
					}
				case "POST " + teamGrantTestBindingURL + ":revoke":
					writes.Add(1)
					raw, err := io.ReadAll(r.Body)
					if reads.Load() != 2 || r.Header.Get("Origin") != "https://"+r.Host || err != nil || string(raw) != "{}" {
						t.Error("revoke started without both resource verification reads or used an unexpected body")
					}
					if tc.deny {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"message":"private native reason"}`)
						return
					}
					_, _ = w.Write(revocationJSON)
				case "GET " + nativeKanameOperationsPath + operatorRevokeTestOp:
					_, _ = w.Write(revocationJSON)
				default:
					t.Errorf("unexpected authorization or mutation path: %s %s", r.Method, r.URL.RequestURI())
				}
			})
			if _, err := client.StartTeamProjectGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding); ExitCode(err) != 2 {
				t.Fatalf("an operator binding entered the ordinary revoke flow: %v", err)
			}
			target := ProjectObserverTarget{ApplicationID: testApp, EnvironmentID: testEnv}
			ticket, err := client.StartTeamProjectOperatorGrantRevoke(t.Context(), primary, projectCreateTestSubject, projectCreateTestAccount,
				projectCreateTestProject, grantReadTestBinding, target)
			if ExitCode(err) != tc.want || err != nil && strings.Contains(err.Error(), "private native reason") {
				t.Fatalf("revoke returned %+v, %v", ticket, err)
			}
			if tc.want != 0 {
				if (writes.Load() == 1) != tc.deny || ticket.OperationID != "" {
					t.Fatalf("unexpected revoke writes: %d, ticket %+v", writes.Load(), ticket)
				}
				return
			}
			done, err := client.PollTeamProjectOperatorGrantRevoke(t.Context(), projectCreateTestSubject, projectCreateTestProject, target, ticket)
			if done != (tc.wantPoll == 0) || ExitCode(err) != tc.wantPoll {
				t.Fatalf("revocation returned %v, %v", done, err)
			}
			details, err := client.GetKanameProjectGrant(t.Context(), projectCreateTestSubject, projectCreateTestProject, grantReadTestBinding)
			if err != nil || details.Status != "REVOKED" || details.SubjectID != teamGrantTestRecipient {
				t.Fatalf("unexpected current binding: %+v, %v", details, err)
			}
			if _, err := client.StartTeamProjectOperatorGrantRevoke(t.Context(), primary, projectCreateTestSubject, projectCreateTestAccount,
				projectCreateTestProject, grantReadTestBinding, target); ExitCode(err) != 2 || writes.Load() != 1 {
				t.Fatalf("already revoked binding was submitted again: %v, %d writes", err, writes.Load())
			}
		})
	}
}
