// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

func TestGetKanameProjectCreateRejectsUnverifiedCredentialAndOperationID(t *testing.T) {
	client := newProjectCreateTestClient(t, "user:usr00000000000000002", func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid input reached Kaname")
	})
	for _, tc := range []struct {
		subject, id string
		code        int
	}{
		{projectCreateTestSubject, "iop00000000000000001/../other", 2},
		{projectCreateTestSubject, "ior00000000000000001", 2},
		{"serviceAccount:usr00000000000000001", projectCreateTestOp, 2},
		{projectCreateTestSubject, projectCreateTestOp, 3},
	} {
		ticket, err := client.GetKanameProjectCreate(t.Context(), tc.subject, tc.id)
		if ticket != (KanameProjectCreateTicket{}) || ExitCode(err) != tc.code {
			t.Fatalf("invalid input yielded %+v and exit %d", ticket, ExitCode(err))
		}
	}
}

func TestPollKanameProjectCreateKeepsOriginalCoordinates(t *testing.T) {
	for _, tc := range []struct {
		field, name, account, project string
	}{
		{"name", "different-project", projectCreateTestAccount, projectCreateTestProject},
		{"account", projectCreateTestName, "acc00000000000000002", projectCreateTestProject},
		{"reserved project", projectCreateTestName, projectCreateTestAccount, "prj00000000000000002"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			op, _ := projectCreateTestOperation(t)
			op.Description = "Create project " + tc.name
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateProjectMetadata{AccountId: tc.account, ProjectId: tc.project})
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != projectCreateTestRead {
					t.Error("poll did not read the bound operation")
				}
				_, _ = w.Write(raw)
			})
			want := projectCreateTestTicket()
			ticket, err := client.PollKanameProjectCreate(t.Context(), projectCreateTestSubject, want)
			if ticket != want || ExitCode(err) != 1 {
				t.Fatalf("poll accepted different coordinates: %+v, %v", ticket, err)
			}
		})
	}
}

func TestGetKanameProjectCreateValidatesWireBeforeReturningReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		alter  func(*testing.T, *operation.Operation, *iamv1.Project)
		status KanameProjectCreateStatus
		code   int
	}{
		{"pending", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Done, op.Result = false, nil
		}, KanameProjectCreatePending, 0},
		{"succeeded", func(_ *testing.T, _ *operation.Operation, p *iamv1.Project) {
			p.Description = "private-description"
		}, KanameProjectCreateSucceeded, 0},
		{"failed", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(codes.AlreadyExists), Message: "private-error"}}
		}, KanameProjectCreateFailed, 6},
		{"foreign actor", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.PrincipalId = "usr00000000000000002"
			op.CreatedBy = op.PrincipalId
		}, "", 1},
		{"wrong principal type", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.PrincipalType = "service_account"
		}, "", 1},
		{"wrong creator", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.CreatedBy = "usr00000000000000002"
		}, "", 1},
		{"wrong operation ID", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Id = "iop00000000000000002"
		}, "", 1},
		{"wrong operation description", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Description = "Update project " + projectCreateTestName
		}, "", 1},
		{"invalid project name", func(_ *testing.T, op *operation.Operation, p *iamv1.Project) {
			p.Name = "secret project"
			op.Description = "Create project " + p.Name
		}, "", 1},
		{"wrong metadata type", func(t *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Metadata = projectCreateTestAny(t, &iamv1.UpdateProjectMetadata{AccountId: projectCreateTestAccount, ProjectId: projectCreateTestProject})
		}, "", 1},
		{"invalid metadata account", func(t *testing.T, op *operation.Operation, p *iamv1.Project) {
			p.AccountId = projectCreateTestProject
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateProjectMetadata{AccountId: p.AccountId, ProjectId: projectCreateTestProject})
		}, "", 1},
		{"invalid metadata project", func(t *testing.T, op *operation.Operation, p *iamv1.Project) {
			p.Id = projectCreateTestAccount
			op.Metadata = projectCreateTestAny(t, &iamv1.CreateProjectMetadata{AccountId: projectCreateTestAccount, ProjectId: p.Id})
		}, "", 1},
		{"response account mismatch", func(_ *testing.T, _ *operation.Operation, p *iamv1.Project) {
			p.AccountId = "acc00000000000000002"
		}, "", 1},
		{"response project mismatch", func(_ *testing.T, _ *operation.Operation, p *iamv1.Project) {
			p.Id = "prj00000000000000002"
		}, "", 1},
		{"response name mismatch", func(_ *testing.T, _ *operation.Operation, p *iamv1.Project) {
			p.Name = "another-project"
		}, "", 1},
		{"wrong response type", func(t *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, &iamv1.CreateProjectMetadata{})}
		}, "", 1},
		{"premature response", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Done = false
		}, "", 1},
		{"missing terminal result", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Result = nil
		}, "", 1},
		{"invalid terminal error", func(_ *testing.T, op *operation.Operation, _ *iamv1.Project) {
			op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(codes.OK), Message: "private-error"}}
		}, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, project := projectCreateTestOperation(t)
			op.Done = true
			result := &operation.Operation_Response{}
			op.Result = result
			tc.alter(t, op, project)
			if op.Result == result {
				result.Response = projectCreateTestAny(t, project)
			}
			raw := federationTestJSON(t, op)
			var reads atomic.Int32
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != projectCreateTestRead || r.ContentLength != 0 {
					t.Error("expected one bodyless read of the selected operation")
				}
				_, _ = w.Write(raw)
			})
			ticket, err := client.GetKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestOp)
			if reads.Load() != 1 || ExitCode(err) != tc.code || ticket.Status != tc.status ||
				(err != nil && strings.Contains(err.Error(), "private-error")) {
				t.Fatalf("unexpected disposition after %d reads: %+v, %v", reads.Load(), ticket, err)
			}
			want := projectCreateTestTicket()
			want.Status = tc.status
			if tc.status == "" {
				want = KanameProjectCreateTicket{}
			}
			resultProject := ticket.Result
			ticket.Result = nil
			if ticket != want {
				t.Fatalf("unexpected receipt coordinates: %+v", ticket)
			}
			if tc.status == KanameProjectCreateSucceeded {
				if resultProject == nil || *resultProject != (KanameProject{ID: want.ProjectID, AccountID: want.AccountID, Name: want.Name}) {
					t.Fatal("missing exact sanitized project result")
				}
			} else if resultProject != nil {
				t.Fatal("exposed a project result before verified success")
			}
			if tc.status == KanameProjectCreateFailed && !errors.Is(err, ErrKanameProjectAlreadyExists) {
				t.Fatal("terminal conflict lost its canonical error")
			}
		})
	}
}
