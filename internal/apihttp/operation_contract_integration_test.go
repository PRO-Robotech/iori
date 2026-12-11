// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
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

type privateReportReceipt interface {
	proto.Message
	GetAddress() *ioriv1.EnvironmentAddress
	GetCommittedAt() *timestamppb.Timestamp
}

func assertPrivateReportReceipt(t *testing.T, admin *pgxpool.Pool, op *operation.Operation,
	subject, key, rpc, typeURL string, want privateReportReceipt) {
	t.Helper()
	var storedAt time.Time
	var storedSubject, storedKind string
	address := want.GetAddress()
	err := admin.QueryRow(t.Context(), `SELECT r.committed_at, r.subject_id, r.subject_kind
		FROM iori.operation_receipts r
		JOIN iori.operation_ids USING (operation_id)
		JOIN iori.audit_events USING (account_id, project_id, application_id, environment_id, operation_id)
		WHERE r.operation_id = $1 AND r.idempotency_key = $2 AND r.rpc = $3 AND r.audience = 'private'
		AND (r.owner_account_id, r.account_id, r.project_id, r.application_id, r.environment_id) = ($4, $4, $5, $6, $7)`,
		op.GetId(), key, rpc, address.GetAccountId(), address.GetProjectId(), address.GetApplicationId(), address.GetEnvironmentId()).
		Scan(&storedAt, &storedSubject, &storedKind)
	if err != nil || storedSubject != "service_account:"+subject || storedKind != "service_account" {
		t.Fatalf("persisted receipt has subject %q of kind %q, want service account %q (err=%v)", storedSubject, storedKind, subject, err)
	}
	at := want.GetCommittedAt()
	if !at.IsValid() || at.GetNanos() != 0 || !storedAt.Equal(at.AsTime()) ||
		!op.GetCreatedAt().IsValid() || !proto.Equal(op.GetCreatedAt(), at) ||
		!op.GetModifiedAt().IsValid() || !proto.Equal(op.GetModifiedAt(), at) {
		t.Fatalf("operation timestamps do not match the stored logical time: SQL %v, expected %v, operation %v", storedAt, at, op)
	}
	if !ids.IsValid(op.GetId(), "ior") || !op.GetDone() || op.GetError() != nil || op.GetMetadata() != nil ||
		op.GetCreatedBy() != subject || op.GetPrincipalId() != subject || op.GetPrincipalType() != "service_account" ||
		op.GetPrincipalDisplayName() != "" || len(op.ProtoReflect().GetUnknown()) != 0 {
		t.Fatalf("unexpected private receipt envelope: %v", op)
	}
	got := want.ProtoReflect().New().Interface()
	response := op.GetResponse()
	if response.GetTypeUrl() != typeURL || len(response.ProtoReflect().GetUnknown()) != 0 ||
		response.UnmarshalTo(got) != nil || !proto.Equal(got, want) {
		t.Fatalf("unexpected private receipt payload: type %q, want %q, got %v, want %v", response.GetTypeUrl(), typeURL, got, want)
	}
}

func assertPrivateTerminalOperation(t *testing.T, admin *pgxpool.Pool, ops operation.OperationServiceClient,
	caller context.Context, accepted *operation.Operation, replay func() (*operation.Operation, error)) {
	t.Helper()
	before := privateOperationEffects(t, admin)
	assertUnchanged := func(step string) {
		t.Helper()
		if privateOperationEffects(t, admin) != before {
			t.Fatalf("%s changed stored revisions, assignments, reports, receipts, audit, or idempotency", step)
		}
	}
	get := &operation.GetOperationRequest{OperationId: accepted.GetId()}
	loaded, err := ops.Get(caller, get)
	if err != nil || !proto.Equal(loaded, accepted) {
		t.Fatalf("Get changed the terminal receipt: %v (%v)", loaded, err)
	}
	assertUnchanged("Get")
	_, err = ops.Cancel(caller, &operation.CancelOperationRequest{OperationId: accepted.GetId()})
	assertPrivateOperationFailure(t, err, codes.FailedPrecondition, "OPERATION_TERMINAL", "operation is already complete", "reread_target")
	assertUnchanged("Cancel")
	loaded, err = ops.Get(caller, get)
	if err != nil || !proto.Equal(loaded, accepted) {
		t.Fatalf("Get after Cancel changed the terminal receipt: %v (%v)", loaded, err)
	}
	assertUnchanged("Get after Cancel")
	replayed, err := replay()
	if err != nil || !proto.Equal(replayed, accepted) {
		t.Fatalf("same-key replay changed the terminal receipt: %v (%v)", replayed, err)
	}
	assertUnchanged("same-key replay")
}

func privateOperationEffects(t *testing.T, admin *pgxpool.Pool) string {
	t.Helper()
	var snapshot string
	err := admin.QueryRow(t.Context(), `SELECT jsonb_build_object(
		'revisions', (SELECT jsonb_agg(x ORDER BY environment_id, revision) FROM iori.spec_revisions x),
		'spec_heads', (SELECT jsonb_agg(x ORDER BY environment_id) FROM iori.spec_heads x),
		'generations', (SELECT jsonb_agg(x ORDER BY environment_id, generation) FROM iori.assignment_generations x),
		'activations', (SELECT jsonb_agg(x ORDER BY environment_id, generation) FROM iori.assignment_activations x),
		'assignment_heads', (SELECT jsonb_agg(x ORDER BY environment_id) FROM iori.assignment_heads x),
		'target_counts', (SELECT jsonb_agg(x ORDER BY account_id, project_id, controller_subject_id) FROM iori.controller_target_counts x),
		'fence_proofs', (SELECT jsonb_agg(x ORDER BY issuer, proof_type, jti) FROM iori.fence_proofs x),
		'status', (SELECT jsonb_agg(x ORDER BY environment_id, generation, sequence) FROM iori.status_observations x),
		'routes', (SELECT jsonb_agg(x ORDER BY environment_id, generation, sequence, route_id, route_version) FROM iori.status_route_observations x),
		'retirements', (SELECT jsonb_agg(x ORDER BY environment_id, route_id, route_version, removed_at_revision) FROM iori.route_retirements x),
		'ids', (SELECT jsonb_agg(x ORDER BY operation_id) FROM iori.operation_ids x),
		'receipts', (SELECT jsonb_agg(x ORDER BY operation_id) FROM iori.operation_receipts x),
		'audit', (SELECT jsonb_agg(x ORDER BY event_id) FROM iori.audit_events x),
		'barrier_keys', (SELECT jsonb_agg(x ORDER BY environment_id, subject_id, idempotency_key) FROM iori.barrier_receipt_keys x),
		'status_keys', (SELECT jsonb_agg(x ORDER BY environment_id, subject_id, idempotency_key) FROM iori.status_receipt_keys x))::text`).Scan(&snapshot)
	if err != nil {
		t.Fatalf("read private operation effects: %v", err)
	}
	return snapshot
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
