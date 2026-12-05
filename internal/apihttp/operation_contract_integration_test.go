// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"maps"
	"net/http"
	"strconv"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func assertPublicTerminalOperation(t *testing.T, request func(method, path string) httpResult, accepted *operation.Operation) {
	t.Helper()
	if !ids.IsValid(accepted.GetId(), "ior") || !accepted.GetDone() || accepted.GetResponse() == nil {
		t.Fatalf("expected a terminal typed receipt: %v", accepted)
	}
	path := "/operations/" + accepted.GetId()
	before, after := new(operation.Operation), new(operation.Operation)
	firstID := request(http.MethodGet, path).decode(t, before)
	cancel := request(http.MethodPost, path+":cancel")
	assertPublicOperationFailure(t, cancel, http.StatusBadRequest, codes.FailedPrecondition,
		"OPERATION_TERMINAL", "operation is already complete", "reread_target")
	lastID := request(http.MethodGet, path).decode(t, after)
	if firstID == lastID || firstID == cancel.header.Get("X-Request-Id") || lastID == cancel.header.Get("X-Request-Id") ||
		!proto.Equal(accepted, before) || !proto.Equal(before, after) {
		t.Fatalf("reading or cancelling changed the terminal operation: before %v, after %v", before, after)
	}
}

func assertPrivateOperationFailure(t *testing.T, err error, code codes.Code, reason, message, action string) {
	t.Helper()
	failure, ok := status.FromError(err)
	if !ok || failure.Code() != code || failure.Message() != message || len(failure.Details()) != 1 {
		t.Fatalf("unexpected private operation error: %v", err)
	}
	info, ok := failure.Details()[0].(*errdetails.ErrorInfo)
	if !ok || info.GetDomain() != "iori.kacho.cloud" || info.GetReason() != reason ||
		!maps.Equal(info.GetMetadata(), map[string]string{"nextAction": action, "retryable": strconv.FormatBool(code == codes.Unavailable)}) {
		t.Fatalf("unexpected private operation details: %v", err)
	}
}

func assertPublicHiddenOperation(t *testing.T, request func(method, path string) httpResult, operationID string) {
	t.Helper()
	for _, id := range []string{operationID, ids.NewID("ior")} {
		path := "/operations/" + id
		for _, result := range []httpResult{request(http.MethodGet, path), request(http.MethodPost, path+":cancel")} {
			assertPublicOperationFailure(t, result, http.StatusNotFound, codes.NotFound,
				"TARGET_NOT_FOUND", "target not found", "choose_context")
		}
	}
}

func assertPrivateOperationUnavailable(t *testing.T, err error) {
	t.Helper()
	assertPrivateOperationFailure(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE", "required dependency is unavailable", "retry_same_request")
}

func assertPublicOperationUnavailable(t *testing.T, response httpResult) {
	t.Helper()
	assertPublicOperationFailure(t, response, http.StatusServiceUnavailable, codes.Unavailable,
		"DEPENDENCY_UNAVAILABLE", "required dependency is unavailable", "retry_same_request")
}

func assertPublicOperationFailure(t *testing.T, response httpResult, status int, code codes.Code, reason, message, action string) {
	t.Helper()
	failure := response.fail(t, status, code, reason)
	detail := new(errdetails.ErrorInfo)
	if failure.GetMessage() != message || len(failure.GetDetails()) != 1 ||
		failure.GetDetails()[0].UnmarshalTo(detail) != nil ||
		!maps.Equal(detail.GetMetadata(), map[string]string{"nextAction": action, "retryable": strconv.FormatBool(code == codes.Unavailable)}) ||
		response.header.Get("Cache-Control") != "no-store" || response.header.Get("WWW-Authenticate") != "" {
		t.Fatalf("unexpected public operation error envelope: %s", response.body)
	}
}
