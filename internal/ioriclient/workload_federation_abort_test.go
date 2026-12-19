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
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const federationTestAbortText = "conflicting concurrent change, the operation was not applied; submit a new request"

func federationTestAbortOperation(t *testing.T) *operation.Operation {
	t.Helper()
	op := new(operation.Operation)
	if err := wireJSON.Unmarshal(federationTestOperation(t, nil, federationClient), op); err != nil {
		t.Fatal(err)
	}
	op.Done = true
	op.Result = &operation.Operation_Error{Error: &statuspb.Status{
		Code: int32(codes.Aborted), Message: federationTestAbortText,
	}}
	return op
}

func TestWorkloadFederationConfirmsOnlyPolledAbort(t *testing.T) {
	input := federationTestInput(t)
	sa := federationTestJSON(t, federationServiceAccount())
	op := federationTestAbortOperation(t)
	failed := federationTestJSON(t, op)
	// Kaname preserves Status.details while rewriting a terminal refusal.
	detail, err := anypb.New(wrapperspb.String(nativeBearer))
	if err != nil {
		t.Fatal(err)
	}
	op.GetError().Details = []*anypb.Any{detail}
	withDetails := federationTestJSON(t, op)
	var posts, polls atomic.Int32
	config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "GET " + federationPath:
			_, _ = w.Write(sa)
		case "POST " + federationPath + "/keys":
			posts.Add(1)
			_, _ = w.Write(failed)
		case "GET " + nativeKanameOperationsPath + federationOp:
			polls.Add(1)
			_, _ = w.Write(withDetails)
		default:
			t.Error("unexpected Kaname endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := federationTestClient(t, config)
	ticket, _, submitErr := client.SubmitWorkloadFederation(t.Context(), input, nativeUser, nil)
	if ticket.OperationID != federationOp || ticket.ClientID != federationClient ||
		ticket.Origin != config.Origin || ticket.SubjectID != nativeUser || ticket.IntentDigest == "" {
		t.Fatalf("submission lost the operation coordinates: %v", submitErr)
	}
	if posts.Load() != 1 || polls.Load() != 0 {
		t.Fatalf("submission sent %d POST requests and %d operation reads", posts.Load(), polls.Load())
	}
	receipt, _, pollErr := client.PollWorkloadFederation(t.Context(), input, ticket, nativeUser)
	if receipt != nil || posts.Load() != 1 || polls.Load() != 1 {
		t.Fatalf("polling an abort produced a receipt or unexpected requests: receipt=%t POST=%d GET=%d",
			receipt != nil, posts.Load(), polls.Load())
	}

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "submit", err: submitErr},
		{name: "poll", err: pollErr, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var abort *WorkloadFederationAbort
			if !errors.As(tc.err, &abort) {
				t.Fatalf("canonical terminal rollback did not return a typed abort: %v", tc.err)
			}
			if abort.Confirms(ticket) != tc.want ||
				tc.err.Error() != "Kaname workload federation operation failed (gRPC code 10)" ||
				ExitCode(tc.err) != 10 || errors.Is(tc.err, ErrAmbiguous) {
				t.Fatalf("unexpected terminal rollback classification: confirms=%t, error=%v",
					abort.Confirms(ticket), tc.err)
			}
			for _, edit := range []func(*WorkloadFederationTicket){
				func(ticket *WorkloadFederationTicket) { ticket.Origin = "https://other.example" },
				func(ticket *WorkloadFederationTicket) { ticket.SubjectID += "a" },
				func(ticket *WorkloadFederationTicket) { ticket.IntentDigest = strings.Repeat("0", 64) },
				func(ticket *WorkloadFederationTicket) { ticket.OperationID = federationSAOp },
				func(ticket *WorkloadFederationTicket) { ticket.ClientID = "soc1123456789abcdefg" },
				func(ticket *WorkloadFederationTicket) { *ticket = WorkloadFederationTicket{} },
			} {
				other := ticket
				edit(&other)
				if abort.Confirms(other) {
					t.Fatal("abort confirmed a different ticket")
				}
			}
		})
	}
}

func TestWorkloadFederationRejectsUnverifiedAbort(t *testing.T) {
	input := federationTestInput(t)
	digest, err := PrepareWorkloadFederation(input)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := anypb.New(&emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		edit       func(*operation.Operation)
		editTicket func(*WorkloadFederationTicket)
		body       []byte
		httpStatus int
		wantNoPoll bool
	}{
		{name: "different message", edit: func(op *operation.Operation) { op.GetError().Message = nativeBearer }},
		{name: "trailing whitespace", edit: func(op *operation.Operation) { op.GetError().Message += " " }},
		{name: "different code", edit: func(op *operation.Operation) { op.GetError().Code = int32(codes.Internal) }},
		{name: "details cannot override another refusal", edit: func(op *operation.Operation) {
			op.GetError().Message = "unrelated refusal"
			op.GetError().Details = []*anypb.Any{detail}
		}},
		{name: "not done", edit: func(op *operation.Operation) { op.Done = false }},
		{name: "different operation", edit: func(op *operation.Operation) { op.Id = federationSAOp }},
		{name: "different principal", edit: func(op *operation.Operation) { op.PrincipalId += "a" }},
		{name: "different author", edit: func(op *operation.Operation) { op.CreatedBy += "a" }},
		{name: "different metadata", edit: func(op *operation.Operation) { op.Metadata = detail }},
		{name: "different ticket client", editTicket: func(ticket *WorkloadFederationTicket) {
			ticket.ClientID = "soc1123456789abcdefg"
		}},
		{name: "empty ticket", editTicket: func(ticket *WorkloadFederationTicket) {
			*ticket = WorkloadFederationTicket{}
		}, wantNoPoll: true},
		{name: "different ticket origin", editTicket: func(ticket *WorkloadFederationTicket) {
			ticket.Origin = "https://other.example"
		}, wantNoPoll: true},
		{name: "different ticket subject", editTicket: func(ticket *WorkloadFederationTicket) {
			ticket.SubjectID += "a"
		}, wantNoPoll: true},
		{name: "different ticket digest", editTicket: func(ticket *WorkloadFederationTicket) {
			ticket.IntentDigest = strings.Repeat("0", 64)
		}, wantNoPoll: true},
		{name: "invalid JSON", body: []byte(`{"done":true,"error":`)},
		{name: "HTTP conflict", httpStatus: http.StatusConflict},
		{name: "lost response", httpStatus: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := federationTestAbortOperation(t)
			if tc.edit != nil {
				tc.edit(op)
			}
			body := tc.body
			if body == nil {
				body = federationTestJSON(t, op)
			}
			var polls atomic.Int32
			config := federationTestServer(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != nativeKanameOperationsPath+federationOp {
					t.Error("unexpected Kaname endpoint")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				polls.Add(1)
				if tc.httpStatus == http.StatusOK {
					w.Header().Set("Content-Length", "4096")
				}
				if tc.httpStatus != 0 {
					w.WriteHeader(tc.httpStatus)
				}
				_, _ = w.Write(body)
			})
			client := federationTestClient(t, config)
			ticket := WorkloadFederationTicket{
				Origin: config.Origin, SubjectID: nativeUser, OperationID: federationOp,
				ClientID: federationClient, IntentDigest: digest,
			}
			if tc.editTicket != nil {
				tc.editTicket(&ticket)
			}
			receipt, _, err := client.PollWorkloadFederation(t.Context(), input, ticket, nativeUser)
			wantPolls := int32(1)
			if tc.wantNoPoll {
				wantPolls = 0
			}
			var abort *WorkloadFederationAbort
			if polls.Load() != wantPolls || receipt != nil || err == nil || errors.As(err, &abort) ||
				strings.Contains(err.Error(), nativeBearer) || strings.Contains(err.Error(), federationTestAbortText) {
				t.Fatalf("unverified rollback had unexpected output: receipt=%t, polls=%d, error=%v",
					receipt != nil, polls.Load(), err)
			}
		})
	}
}
