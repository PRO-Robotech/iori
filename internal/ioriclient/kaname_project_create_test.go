// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	projectCreateTestAccount = "acc00000000000000001"
	projectCreateTestProject = "prj00000000000000001"
	projectCreateTestOp      = "iop00000000000000001"
	projectCreateTestUser    = "usr00000000000000001"
	projectCreateTestSubject = "user:" + projectCreateTestUser
	projectCreateTestName    = "4-web-project"
	projectCreateTestRead    = "/operations/" + projectCreateTestOp
)

func TestKanameProjectCreateAndPollOriginalOperation(t *testing.T) {
	pending, project := projectCreateTestOperation(t)
	completed := proto.CloneOf(pending)
	completed.Done = true
	completed.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, project)}
	pendingJSON, completedJSON := federationTestJSON(t, pending), federationTestJSON(t, completed)
	var posts, reads atomic.Int32
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /iam/v1/projects":
			posts.Add(1)
			var body map[string]string
			if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://"+r.Host ||
				json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(body, map[string]string{
				"accountId": projectCreateTestAccount, "name": projectCreateTestName,
			}) {
				t.Error("project creation did not send the exact proposed account and name")
			}
			_, _ = w.Write(pendingJSON)
		case "GET " + projectCreateTestRead:
			if r.ContentLength != 0 {
				t.Error("unexpected operation read body")
			}
			if reads.Add(1) == 1 {
				_, _ = w.Write(pendingJSON)
			} else {
				_, _ = w.Write(completedJSON)
			}
		default:
			t.Error("unexpected Kaname request")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ticket, err := client.StartKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestName)
	if err != nil || ticket != projectCreateTestTicket() {
		t.Fatalf("start ticket = %+v, %v", ticket, err)
	}
	if after, err := client.PollKanameProjectCreate(t.Context(), projectCreateTestSubject, ticket); err != nil || after != ticket {
		t.Fatalf("pending read = %+v, %v", after, err)
	}
	after, err := client.PollKanameProjectCreate(t.Context(), projectCreateTestSubject, ticket)
	if err != nil || after.Status != KanameProjectCreateSucceeded || after.Result == nil ||
		*after.Result != (KanameProject{ID: projectCreateTestProject, Name: projectCreateTestName, AccountID: projectCreateTestAccount}) ||
		after.ProjectID != ticket.ProjectID || after.OperationID != ticket.OperationID {
		t.Fatalf("terminal read = %+v, %v", after, err)
	}
	if posts.Load() != 1 || reads.Load() != 2 {
		t.Fatalf("unexpected exchanges: POST=%d GET=%d", posts.Load(), reads.Load())
	}
}

func TestKanameProjectCreateRejectsUnverifiedInputBeforeNetwork(t *testing.T) {
	client := newProjectCreateTestClient(t, "user:usr00000000000000002", func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid operation sent a request")
	})
	if ValidKanameProjectCreate(projectCreateTestAccount, "") || ValidKanameProjectCreate(projectCreateTestAccount, "web-") ||
		ValidKanameProjectCreate(projectCreateTestAccount, strings.Repeat("a", 64)) || !ValidKanameProjectCreate(projectCreateTestAccount, "a") {
		t.Fatal("project name validator diverged from the explicit Kaname name form")
	}
	if _, err := client.StartKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestName); !errors.Is(err, ErrKanameProjectCreateRejected) || ExitCode(err) != 3 {
		t.Fatalf("wrong credential subject = %v", err)
	}
	ticket := projectCreateTestTicket()
	ticket.OperationID = "../projects"
	if _, err := client.PollKanameProjectCreate(t.Context(), projectCreateTestSubject, ticket); ExitCode(err) != 2 {
		t.Fatalf("invalid operation coordinate = %v", err)
	}
}

func TestKanameProjectCreateCanceledBeforeSending(t *testing.T) {
	client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) { t.Error("canceled command sent a request") })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := client.StartKanameProjectCreate(ctx, projectCreateTestSubject, projectCreateTestAccount, projectCreateTestName)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrAmbiguous) || errors.Is(err, ErrKanameProjectCreateRejected) || ExitCode(err) != 130 {
		t.Fatal("pre-dispatch cancellation must remain a local interruption")
	}
}

func TestKanameProjectCreateDoesNotReplayUncertainPost(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusServiceUnavailable, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var posts atomic.Int32
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/iam/v1/projects" {
					t.Error("project creation followed a redirect or polled an unknown operation")
				}
				w.Header().Set("Location", "/unexpected")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"id":`))
			})
			ticket, err := client.StartKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestName)
			if ticket != (KanameProjectCreateTicket{}) || !errors.Is(err, ErrKanameProjectCreateUncertain) ||
				!errors.Is(err, ErrAmbiguous) || posts.Load() != 1 {
				t.Fatalf("unknown outcome = %+v, %v after %d exchanges", ticket, err, posts.Load())
			}
		})
	}
}

func TestKanameProjectCreatePollChecksOperationAndTypedResponse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*operation.Operation, *iamv1.Project) proto.Message
	}{
		{"wrong operation ID", func(op *operation.Operation, p *iamv1.Project) proto.Message {
			op.Id = "iop00000000000000002"
			return p
		}},
		{"wrong actor", func(op *operation.Operation, p *iamv1.Project) proto.Message {
			op.PrincipalId = "usr00000000000000002"
			op.CreatedBy = op.PrincipalId
			return p
		}},
		{"wrong method", func(op *operation.Operation, p *iamv1.Project) proto.Message {
			op.Description = "Update project " + projectCreateTestName
			return p
		}},
		{"wrong response type", func(op *operation.Operation, _ *iamv1.Project) proto.Message {
			return &iamv1.CreateProjectMetadata{AccountId: projectCreateTestAccount, ProjectId: projectCreateTestProject}
		}},
		{"wrong account", func(_ *operation.Operation, p *iamv1.Project) proto.Message {
			p.AccountId = "acc00000000000000002"
			return p
		}},
		{"wrong project", func(_ *operation.Operation, p *iamv1.Project) proto.Message {
			p.Id = "prj00000000000000002"
			return p
		}},
		{"wrong name", func(_ *operation.Operation, p *iamv1.Project) proto.Message {
			p.Name = "elsewhere"
			return p
		}},
		{"pending with response", func(op *operation.Operation, p *iamv1.Project) proto.Message {
			op.Done = false
			return p
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, project := projectCreateTestOperation(t)
			op.Done = true
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, tc.alter(op, project))}
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != projectCreateTestRead {
					t.Error("poll did not target the saved operation")
				}
				_, _ = w.Write(raw)
			})
			ticket := projectCreateTestTicket()
			after, err := client.PollKanameProjectCreate(t.Context(), projectCreateTestSubject, ticket)
			if err == nil || after != ticket || errors.Is(err, ErrKanameProjectCreateRejected) {
				t.Fatalf("mismatched Kaname operation changed the outcome: %+v, %v", after, err)
			}
		})
	}
}

func TestKanameProjectCreateDistinguishesTerminalStatusFromUnknownOutcome(t *testing.T) {
	for _, tc := range []struct {
		code   codes.Code
		status KanameProjectCreateStatus
		exit   int
		cause  error
	}{
		{codes.AlreadyExists, KanameProjectCreateFailed, 6, ErrKanameProjectAlreadyExists},
		{codes.PermissionDenied, KanameProjectCreateFailed, 4, ErrKanameProjectCreateRejected},
		{codes.Unavailable, KanameProjectCreateFailed, 10, ErrKanameProjectCreateRejected},
		{codes.OK, KanameProjectCreatePending, 10, ErrKanameProjectCreateUncertain},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			op, _ := projectCreateTestOperation(t)
			op.Done = true
			op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(tc.code), Message: "opaque-server-detail"}}
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(raw)
			})
			ticket, err := client.StartKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestName)
			if !errors.Is(err, tc.cause) || ExitCode(err) != tc.exit || strings.Contains(err.Error(), "opaque-server-detail") ||
				ticket.Status != tc.status || ticket.OperationID != projectCreateTestOp || ticket.ProjectID != projectCreateTestProject || ticket.Result != nil {
				t.Fatalf("start with %s = %+v, %v", tc.code, ticket, err)
			}
			after, err := client.PollKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestTicket())
			if err == nil || after.Status != tc.status || after.Result != nil || after.OperationID != projectCreateTestOp ||
				(tc.status == KanameProjectCreateFailed && !errors.Is(err, tc.cause)) {
				t.Fatalf("poll with %s = %+v, %v", tc.code, after, err)
			}
		})
	}
}

func TestKanameProjectCreateRejectsForeignMetadataOnPost(t *testing.T) {
	for _, metadata := range []proto.Message{
		&iamv1.UpdateProjectMetadata{AccountId: projectCreateTestAccount, ProjectId: projectCreateTestProject},
		&iamv1.CreateProjectMetadata{AccountId: "acc00000000000000002", ProjectId: projectCreateTestProject},
		&iamv1.CreateProjectMetadata{AccountId: projectCreateTestAccount, ProjectId: projectCreateTestOp},
	} {
		op, _ := projectCreateTestOperation(t)
		op.Metadata = projectCreateTestAny(t, metadata)
		raw := federationTestJSON(t, op)
		client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(raw)
		})
		ticket, err := client.StartKanameProjectCreate(t.Context(), projectCreateTestSubject, projectCreateTestAccount, projectCreateTestName)
		if ticket != (KanameProjectCreateTicket{}) || !errors.Is(err, ErrKanameProjectCreateUncertain) {
			t.Fatalf("foreign metadata %v produced %+v, %v", metadata, ticket, err)
		}
	}
}

func projectCreateTestTicket() KanameProjectCreateTicket {
	return KanameProjectCreateTicket{AccountID: projectCreateTestAccount, Name: projectCreateTestName,
		OperationID: projectCreateTestOp, ProjectID: projectCreateTestProject, Status: KanameProjectCreatePending}
}

func projectCreateTestOperation(t *testing.T) (*operation.Operation, *iamv1.Project) {
	t.Helper()
	return &operation.Operation{
		Id: projectCreateTestOp, Description: "Create project " + projectCreateTestName,
		CreatedBy: projectCreateTestUser, PrincipalType: "user", PrincipalId: projectCreateTestUser,
		Metadata: projectCreateTestAny(t, &iamv1.CreateProjectMetadata{AccountId: projectCreateTestAccount, ProjectId: projectCreateTestProject}),
	}, &iamv1.Project{Id: projectCreateTestProject, AccountId: projectCreateTestAccount, Name: projectCreateTestName}
}

func projectCreateTestAny(t *testing.T, message proto.Message) *anypb.Any {
	t.Helper()
	value, err := anypb.New(message)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func newProjectCreateTestClient(t *testing.T, subject string, handler http.HandlerFunc) *ChildRegistrationClient {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+nativeBearer || r.URL.RawQuery != "" {
			t.Error("expected only the verified Kaname user credential and no query")
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	config := testConfig(t, server)
	client, err := NewChildRegistrationClient(ChildRegistrationConfig{
		Origin: config.Origin, CAFile: config.CAFile,
		Credentials: func(context.Context) (Credential, error) {
			return Credential{SubjectID: subject, ClientID: "kaname-cli", Bearer: nativeBearer}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}
