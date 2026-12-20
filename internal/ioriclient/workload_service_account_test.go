// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestWorkloadServiceAccountPollsOriginalUserOperation(t *testing.T) {
	meta, err := anypb.New(&iamv1.CreateServiceAccountMetadata{AccountId: federationAccount, ServiceAccountId: federationSVA})
	if err != nil {
		t.Fatal(err)
	}
	result, err := anypb.New(federationServiceAccount())
	if err != nil {
		t.Fatal(err)
	}
	actor := strings.TrimPrefix(nativeUser, "user:")
	op := &operation.Operation{Id: federationOp, Metadata: meta, PrincipalType: "user", PrincipalId: actor, CreatedBy: actor}
	pending := federationTestJSON(t, op)
	op.Done, op.Result = true, &operation.Operation_Response{Response: result}
	confirmed := federationTestJSON(t, op)
	var marked atomic.Bool
	var posts, reads atomic.Int32
	config := federationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST " + createWorkloadServiceAccountPath:
			posts.Add(1)
			var request iamv1.CreateServiceAccountRequest
			body, err := io.ReadAll(r.Body)
			if err != nil || wireJSON.Unmarshal(body, &request) != nil || !marked.Load() ||
				request.GetAccountId() != federationAccount || request.GetName() != "iori-"+testApp ||
				len(request.GetLabels()) != 1 || request.GetLabels()[WorkloadReservationLabel] != "ior0123456789abcdefg" || len(request.GetAccessLabels()) != 0 {
				t.Error("create did not use the durable registering user's exact account and application")
			}
			_, _ = w.Write(pending)
		case "GET " + nativeKanameOperationsPath + federationOp:
			reads.Add(1)
			_, _ = w.Write(confirmed)
		default:
			t.Error("unexpected Kaname endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := federationTestClient(t, config)
	ticket, _, err := client.SubmitWorkloadServiceAccount(t.Context(), federationAccount, testApp, nativeUser, "ior0123456789abcdefg", func() error {
		marked.Store(true)
		return nil
	})
	if err != nil || ticket != (WorkloadServiceAccountTicket{OperationID: federationOp, ServiceAccountID: federationSVA}) {
		t.Fatalf("submission did not return the saved operation: %+v, %v", ticket, err)
	}
	if complete, _, err := client.PollWorkloadServiceAccount(t.Context(), federationAccount, testApp, nativeUser, ticket); err != nil || !complete {
		t.Fatalf("poll did not confirm created service account: %v", err)
	}
	if complete, _, err := client.PollWorkloadServiceAccount(t.Context(), "acc00000000000000008", testApp, nativeUser, ticket); err == nil || complete {
		t.Fatal("poll accepted an operation for another account")
	}
	if posts.Load() != 1 || reads.Load() != 2 {
		t.Fatal("reading the saved operation sent another operation")
	}
}

func TestWorkloadServiceAccountKeepsKnownOperationOnInvalidResult(t *testing.T) {
	metadata, err := anypb.New(&iamv1.CreateServiceAccountMetadata{AccountId: federationAccount, ServiceAccountId: federationSVA})
	if err != nil {
		t.Fatal(err)
	}
	foreign := federationServiceAccount()
	foreign.Name = "another-service-account"
	result, err := anypb.New(foreign)
	if err != nil {
		t.Fatal(err)
	}
	actor := strings.TrimPrefix(nativeUser, "user:")
	op := &operation.Operation{Id: federationOp, Metadata: metadata, PrincipalType: "user", PrincipalId: actor, CreatedBy: actor,
		Done: true, Result: &operation.Operation_Response{Response: result}}
	ticket, done, err := decodeWorkloadServiceAccount(federationTestJSON(t, op), federationAccount, testApp, nativeUser,
		WorkloadServiceAccountTicket{})
	if err == nil || done || ticket != (WorkloadServiceAccountTicket{OperationID: federationOp, ServiceAccountID: federationSVA}) {
		t.Fatalf("an invalid result should retain only the confirmed operation coordinates: %+v, %t, %v", ticket, done, err)
	}
}

func TestWorkloadServiceAccountReportsTerminalOperationCode(t *testing.T) {
	op := workloadServiceAccountTestOperation(t, federationSAOp, nil)
	op.Done = true
	op.Result = &operation.Operation_Error{Error: &statuspb.Status{
		Code: int32(codes.PermissionDenied), Message: nativeBearer,
	}}
	expected := WorkloadServiceAccountTicket{OperationID: federationSAOp, ServiceAccountID: federationSVA}
	ticket, done, err := decodeWorkloadServiceAccount(federationTestJSON(t, op), federationAccount, testApp, nativeUser, expected)
	if err == nil || err.Error() != "Kaname rejected the workload service account operation (gRPC code 7)" || done || ticket != expected {
		t.Fatalf("want the known operation and a safe failure diagnosis, got done=%t, error %v", done, err)
	}
}

func workloadServiceAccountTestOperation(t *testing.T, operationID string, account *iamv1.ServiceAccount) *operation.Operation {
	t.Helper()
	metadata, err := anypb.New(&iamv1.CreateServiceAccountMetadata{AccountId: federationAccount, ServiceAccountId: federationSVA})
	if err != nil {
		t.Fatal(err)
	}
	actor := strings.TrimPrefix(nativeUser, "user:")
	op := &operation.Operation{Id: operationID, Metadata: metadata, PrincipalType: "user", PrincipalId: actor, CreatedBy: actor}
	if account != nil {
		response, err := anypb.New(account)
		if err != nil {
			t.Fatal(err)
		}
		op.Done, op.Result = true, &operation.Operation_Response{Response: response}
	}
	return op
}
