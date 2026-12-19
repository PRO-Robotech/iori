// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

const (
	accountCreateTestAccount = "acc00000000000000001"
	accountCreateTestProject = "prj00000000000000001"
	accountCreateTestOp      = "iop00000000000000001"
	accountCreateTestUser    = "usr00000000000000001"
	accountCreateTestSubject = "user:" + accountCreateTestUser
	accountCreateTestName    = "4-team-account"
	accountCreateTestRead    = "/operations/" + accountCreateTestOp
)

func TestKanameAccountCreateAndReadOriginalOperation(t *testing.T) {
	pending, account := accountCreateTestOperation(t)
	completed := proto.CloneOf(pending)
	completed.Done = true
	completed.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, account)}
	pendingJSON, completedJSON := federationTestJSON(t, pending), federationTestJSON(t, completed)
	var posts, reads atomic.Int32
	client := newProjectCreateTestClient(t, accountCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /iam/v1/accounts":
			posts.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != `{"name":"4-team-account"}` ||
				r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://"+r.Host {
				t.Error("account creation did not send the exact team name")
			}
			_, _ = w.Write(pendingJSON)
		case "GET " + accountCreateTestRead:
			if r.ContentLength != 0 {
				t.Error("unexpected operation read body")
			}
			if reads.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				_, _ = w.Write(completedJSON)
			}
		default:
			t.Error("unexpected Kaname request")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ticket, err := client.StartKanameAccountCreate(t.Context(), accountCreateTestSubject, accountCreateTestName)
	if err != nil || ticket != accountCreateTestTicket() {
		t.Fatalf("start = %+v, %v", ticket, err)
	}
	if raw, err := json.Marshal(ticket); err != nil || strings.Contains(string(raw), accountCreateTestAccount) ||
		strings.Contains(string(raw), accountCreateTestProject) {
		t.Fatalf("pending receipt exposes reserved resource IDs: %s, %v", raw, err)
	}
	if after, err := client.PollKanameAccountCreate(t.Context(), accountCreateTestSubject, ticket); err == nil || after != ticket {
		t.Fatalf("interrupted read changed the receipt: %+v, %v", after, err)
	}
	after, err := client.PollKanameAccountCreate(t.Context(), accountCreateTestSubject, ticket)
	if err != nil || after.Status != KanameAccountCreateSucceeded || after.OperationID != ticket.OperationID || after.Result == nil {
		t.Fatalf("completed read = %+v, %v", after, err)
	}
	wantResult := `{"accountId":"acc00000000000000001","defaultProjectId":"prj00000000000000001"}`
	if raw, err := json.Marshal(after.Result); err != nil || string(raw) != wantResult {
		t.Fatalf("sanitized result = %s, %v", raw, err)
	}
	resumed, err := client.GetKanameAccountCreate(t.Context(), accountCreateTestSubject, ticket.OperationID)
	if err != nil || resumed.Status != after.Status || resumed.OperationID != after.OperationID || resumed.Result == nil || *resumed.Result != *after.Result {
		t.Fatalf("read with saved operation ID = %+v, %v", resumed, err)
	}
	if posts.Load() != 1 || reads.Load() != 3 {
		t.Fatalf("unexpected exchanges: POST=%d GET=%d", posts.Load(), reads.Load())
	}
}

func TestKanameAccountCreateRejectsInvalidInputBeforeNetwork(t *testing.T) {
	for _, name := range []string{"", "team-", "Team", "personal-cloud-team", "acc00000000000000001", strings.Repeat("a", 64)} {
		if ValidKanameAccountCreate(name) {
			t.Errorf("accepted invalid name %q", name)
		}
	}
	for _, name := range []string{"a", "4-team", "personal-cloudteam", strings.Repeat("a", 63)} {
		if !ValidKanameAccountCreate(name) {
			t.Errorf("rejected valid name %q", name)
		}
	}
	client := newProjectCreateTestClient(t, "user:usr00000000000000002", func(w http.ResponseWriter, r *http.Request) {
		t.Error("locally rejected request reached Kaname")
		w.WriteHeader(http.StatusInternalServerError)
	})
	if _, err := client.StartKanameAccountCreate(t.Context(), accountCreateTestSubject, accountCreateTestName); !errors.Is(err, ErrKanameAccountCreateRejected) || ExitCode(err) != 3 {
		t.Fatalf("credential subject mismatch = %v", err)
	}
	if _, err := client.StartKanameAccountCreate(t.Context(), "service-account:sva00000000000000001", accountCreateTestName); !errors.Is(err, ErrKanameAccountCreateRejected) || ExitCode(err) != 2 {
		t.Fatalf("machine principal = %v", err)
	}
	if _, err := client.GetKanameAccountCreate(t.Context(), accountCreateTestSubject, "../iam/v1/accounts"); ExitCode(err) != 2 {
		t.Fatalf("invalid operation ID = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.StartKanameAccountCreate(ctx, accountCreateTestSubject, accountCreateTestName); !errors.Is(err, context.Canceled) || errors.Is(err, ErrAmbiguous) {
		t.Fatalf("pre-dispatch cancellation = %v", err)
	}
}

func TestKanameAccountCreateDoesNotReplayUncertainPost(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusServiceUnavailable, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var posts atomic.Int32
			client := newProjectCreateTestClient(t, accountCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/iam/v1/accounts" {
					t.Error("account creation followed a redirect or retried an uncertain creation")
				}
				w.Header().Set("Location", "/unexpected")
				w.Header().Set("Content-Length", "100")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"id":`)
			})
			ticket, err := client.StartKanameAccountCreate(t.Context(), accountCreateTestSubject, accountCreateTestName)
			if ticket != (KanameAccountCreateTicket{}) || !errors.Is(err, ErrKanameAccountCreateUncertain) ||
				!errors.Is(err, ErrAmbiguous) || posts.Load() != 1 {
				t.Fatalf("unknown outcome = %+v, %v after %d exchanges", ticket, err, posts.Load())
			}
		})
	}
}

func TestKanameAccountCreateRejectsMismatchedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*operation.Operation, *iamv1.CreateAccountMetadata, *iamv1.Account)
	}{
		{"operation ID", func(op *operation.Operation, _ *iamv1.CreateAccountMetadata, _ *iamv1.Account) {
			op.Id = "iop00000000000000002"
		}},
		{"principal", func(op *operation.Operation, _ *iamv1.CreateAccountMetadata, _ *iamv1.Account) {
			op.PrincipalId = "usr00000000000000002"
			op.CreatedBy = op.PrincipalId
		}},
		{"operation method", func(op *operation.Operation, _ *iamv1.CreateAccountMetadata, _ *iamv1.Account) {
			op.Description = "Update account " + accountCreateTestName
		}},
		{"reserved account ID", func(_ *operation.Operation, m *iamv1.CreateAccountMetadata, _ *iamv1.Account) {
			m.AccountId = "acc00000000000000002"
		}},
		{"reserved default project ID", func(_ *operation.Operation, m *iamv1.CreateAccountMetadata, _ *iamv1.Account) {
			m.DefaultProjectId = "prj00000000000000002"
		}},
		{"result account ID", func(_ *operation.Operation, _ *iamv1.CreateAccountMetadata, a *iamv1.Account) {
			a.Id = "acc00000000000000002"
		}},
		{"result owner", func(_ *operation.Operation, _ *iamv1.CreateAccountMetadata, a *iamv1.Account) {
			a.OwnerUserId = "usr00000000000000002"
		}},
		{"result name", func(_ *operation.Operation, _ *iamv1.CreateAccountMetadata, a *iamv1.Account) {
			a.Name = "different-team"
		}},
		{"pending with result", func(op *operation.Operation, _ *iamv1.CreateAccountMetadata, _ *iamv1.Account) {
			op.Done = false
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, account := accountCreateTestOperation(t)
			metadata := &iamv1.CreateAccountMetadata{AccountId: accountCreateTestAccount, DefaultProjectId: accountCreateTestProject}
			op.Done = true
			tc.alter(op, metadata, account)
			op.Metadata = projectCreateTestAny(t, metadata)
			op.Result = &operation.Operation_Response{Response: projectCreateTestAny(t, account)}
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, accountCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != accountCreateTestRead {
					t.Error("read did not target the saved operation")
				}
				_, _ = w.Write(raw)
			})
			ticket := accountCreateTestTicket()
			if after, err := client.PollKanameAccountCreate(t.Context(), accountCreateTestSubject, ticket); after != ticket || err == nil || errors.Is(err, ErrKanameAccountCreateRejected) {
				t.Fatalf("mismatched response changed the receipt: %+v, %v", after, err)
			}
			if tc.name == "principal" {
				if after, err := client.GetKanameAccountCreate(t.Context(), accountCreateTestSubject, ticket.OperationID); after != (KanameAccountCreateTicket{}) || err == nil {
					t.Fatalf("read disclosed another user's operation: %+v, %v", after, err)
				}
			}
		})
	}
}

func TestKanameAccountCreateTerminalFailureAndUnknown(t *testing.T) {
	for _, tc := range []struct {
		code   codes.Code
		status KanameAccountCreateStatus
		exit   int
		cause  error
	}{
		{codes.AlreadyExists, KanameAccountCreateFailed, 6, ErrKanameAccountAlreadyExists},
		{codes.PermissionDenied, KanameAccountCreateFailed, 4, ErrKanameAccountCreateRejected},
		{codes.OK, KanameAccountCreatePending, 10, ErrKanameAccountCreateUncertain},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			op, _ := accountCreateTestOperation(t)
			op.Done = true
			op.Result = &operation.Operation_Error{Error: &statuspb.Status{Code: int32(tc.code), Message: "upstream detail"}}
			raw := federationTestJSON(t, op)
			client := newProjectCreateTestClient(t, accountCreateTestSubject, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(raw)
			})
			ticket, err := client.StartKanameAccountCreate(t.Context(), accountCreateTestSubject, accountCreateTestName)
			if !errors.Is(err, tc.cause) || ExitCode(err) != tc.exit || strings.Contains(err.Error(), "upstream detail") ||
				ticket.Status != tc.status || ticket.OperationID != accountCreateTestOp || ticket.Result != nil {
				t.Fatalf("start with %s = %+v, %v", tc.code, ticket, err)
			}
		})
	}
}

func TestKanameAccountCreateRejectsWrongMetadataOnPost(t *testing.T) {
	for _, metadata := range []proto.Message{
		&iamv1.UpdateAccountMetadata{AccountId: accountCreateTestAccount},
		&iamv1.CreateAccountMetadata{AccountId: accountCreateTestAccount},
	} {
		op, _ := accountCreateTestOperation(t)
		op.Metadata = projectCreateTestAny(t, metadata)
		raw := federationTestJSON(t, op)
		client := newProjectCreateTestClient(t, accountCreateTestSubject, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(raw)
		})
		if ticket, err := client.StartKanameAccountCreate(t.Context(), accountCreateTestSubject, accountCreateTestName); ticket != (KanameAccountCreateTicket{}) || !errors.Is(err, ErrKanameAccountCreateUncertain) {
			t.Fatalf("invalid metadata produced %+v, %v", ticket, err)
		}
	}
}

func accountCreateTestTicket() KanameAccountCreateTicket {
	return KanameAccountCreateTicket{
		Name: accountCreateTestName, OperationID: accountCreateTestOp, AccountID: accountCreateTestAccount,
		DefaultProjectID: accountCreateTestProject, Status: KanameAccountCreatePending,
	}
}

func accountCreateTestOperation(t *testing.T) (*operation.Operation, *iamv1.Account) {
	t.Helper()
	return &operation.Operation{
			Id: accountCreateTestOp, Description: "Create account " + accountCreateTestName,
			CreatedBy: accountCreateTestUser, PrincipalType: "user", PrincipalId: accountCreateTestUser,
			Metadata: projectCreateTestAny(t, &iamv1.CreateAccountMetadata{AccountId: accountCreateTestAccount, DefaultProjectId: accountCreateTestProject}),
		}, &iamv1.Account{
			Id: accountCreateTestAccount, Name: accountCreateTestName, OwnerUserId: accountCreateTestUser,
			Description: "raw account detail", Labels: map[string]string{"private": "value"},
		}
}
