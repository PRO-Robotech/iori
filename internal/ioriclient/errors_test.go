// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestSpecRequestsRecognizeDatabaseRequestsImmutable(t *testing.T) {
	for _, tc := range []struct {
		verb, field, key string
	}{
		{verb: "validateSpec", field: "/databaseRequests"},
		{verb: "replaceSpec", field: "/spec/databaseRequests", key: testKey},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			failure := apierror.Field(codes.FailedPrecondition, "DATABASE_REQUESTS_IMMUTABLE", tc.field, "CONFLICT",
				"keep all existing database request IDs and classes")
			body, err := protojson.Marshal(status.Convert(failure).Proto())
			if err != nil {
				t.Fatal(err)
			}
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.RequestURI() != envPath+":"+tc.verb || r.Header.Get("Idempotency-Key") != tc.key {
					t.Error("unexpected spec request")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", testRequest)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(body)
			})
			var meta ResponseMeta
			if tc.key == "" {
				_, meta, err = client.ValidateSpec(t.Context(), testEnv, replaceInput().GetSpec())
			} else {
				_, meta, err = client.ReplaceSpec(t.Context(), &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, replaceInput(), tc.key)
			}
			var typed *APIError
			if !errors.As(err, &typed) || errors.Is(err, ErrAmbiguous) || typed.Code != codes.FailedPrecondition ||
				typed.Reason != "DATABASE_REQUESTS_IMMUTABLE" || typed.Retryable || typed.NextAction != "fix_input" ||
				len(typed.FieldViolations) != 1 || typed.FieldViolations[0] != (FieldViolation{Field: tc.field, Reason: "CONFLICT"}) ||
				meta.HTTPStatus != http.StatusBadRequest || meta.RequestID != testRequest {
				t.Fatalf("expected a definite database request conflict, got %v with metadata %+v", err, meta)
			}
		})
	}
}

func TestRejectInvalidDatabaseRequestsConflict(t *testing.T) {
	for _, tc := range []struct {
		name, reason, field, violation string
		code                           codes.Code
		httpStatus                     int
		mutation                       bool
	}{
		{"wrong HTTP status", "DATABASE_REQUESTS_IMMUTABLE", "/spec/databaseRequests", "CONFLICT", codes.FailedPrecondition, http.StatusConflict, true},
		{"wrong status code", "DATABASE_REQUESTS_IMMUTABLE", "/spec/databaseRequests", "CONFLICT", codes.InvalidArgument, http.StatusBadRequest, true},
		{"wrong error reason", "UNKNOWN_IMMUTABILITY", "/spec/databaseRequests", "CONFLICT", codes.FailedPrecondition, http.StatusBadRequest, true},
		{"wrong violation reason", "DATABASE_REQUESTS_IMMUTABLE", "/spec/databaseRequests", "FORMAT", codes.FailedPrecondition, http.StatusBadRequest, true},
		{"wrong field", "DATABASE_REQUESTS_IMMUTABLE", "/spec/components", "CONFLICT", codes.FailedPrecondition, http.StatusBadRequest, true},
		{"missing field", "DATABASE_REQUESTS_IMMUTABLE", "", "CONFLICT", codes.FailedPrecondition, http.StatusBadRequest, true},
		{"validate field for replace", "DATABASE_REQUESTS_IMMUTABLE", "/databaseRequests", "CONFLICT", codes.FailedPrecondition, http.StatusBadRequest, true},
		{"replace field for validate", "DATABASE_REQUESTS_IMMUTABLE", "/spec/databaseRequests", "CONFLICT", codes.FailedPrecondition, http.StatusBadRequest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := apierror.Field(tc.code, tc.reason, tc.field, tc.violation, "error message")
			body, err := protojson.Marshal(status.Convert(failure).Proto())
			if err != nil {
				t.Fatal(err)
			}
			var typed *APIError
			if got := parseAPIError(body, tc.httpStatus, Challenge{}, tc.mutation); got == nil || errors.As(got, &typed) ||
				errors.Is(got, ErrAmbiguous) != tc.mutation {
				t.Fatalf("accepted invalid conflict as %v", got)
			}
		})
	}
}

func TestDatabaseRequestsConflictDoesNotExposeFieldForOtherReasons(t *testing.T) {
	failure := apierror.Field(codes.InvalidArgument, "SPEC_INVALID", "/databaseRequests", "CONFLICT", "error message")
	body, err := protojson.Marshal(status.Convert(failure).Proto())
	if err != nil {
		t.Fatal(err)
	}
	var typed *APIError
	if got := parseAPIError(body, http.StatusBadRequest, Challenge{}, false); !errors.As(got, &typed) || len(typed.FieldViolations) != 0 {
		t.Fatalf("expected SPEC_INVALID without a conflict field, got %v", got)
	}
}
