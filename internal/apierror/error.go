// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apierror

import (
	"strconv"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

const Domain = "iori.kacho.cloud"

const MaxRetryDelay = 300 * time.Second

func Detail(code codes.Code, reason, message, next string, retryable bool) error {
	result, err := status.New(code, message).WithDetails(&errdetails.ErrorInfo{
		Domain: Domain,
		Reason: reason,
		Metadata: map[string]string{
			"nextAction": next,
			"retryable":  strconv.FormatBool(retryable),
		},
	})
	if err != nil {
		return status.Error(codes.Internal, "internal error")
	}
	return result.Err()
}

func Field(code codes.Code, reason, field, violationReason, message string) error {
	base := status.Convert(Detail(code, reason, message, "fix_input", false))
	result, err := base.WithDetails(&errdetails.BadRequest{
		FieldViolations: []*errdetails.BadRequest_FieldViolation{{
			Field: field, Reason: violationReason, Description: message,
		}},
	})
	if err != nil {
		return status.Error(codes.Internal, "internal error")
	}
	return result.Err()
}

func Authentication() error {
	result, err := status.New(codes.Unauthenticated, "authentication failed").WithDetails(&errdetails.ErrorInfo{
		Domain: Domain, Reason: "AUTHN_REQUIRED",
	})
	if err != nil {
		return status.Error(codes.Internal, "internal error")
	}
	return result.Err()
}

func Dependency() error {
	return Detail(codes.Unavailable, "DEPENDENCY_UNAVAILABLE", "required dependency is unavailable", "retry_same_request", true)
}

func RateLimited(delay time.Duration) error {
	base := status.Convert(Detail(codes.ResourceExhausted, "RATE_LIMITED", "request rate limit exceeded", "retry_same_request", true))
	st, err := base.WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(min(delay, MaxRetryDelay))})
	if err != nil {
		return Internal()
	}
	return st.Err()
}

func NotFound() error {
	return Detail(codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context", false)
}

func Forbidden() error {
	return Detail(codes.PermissionDenied, "FORBIDDEN_ACTION", "action is not permitted", "request_access", false)
}

func Internal() error {
	return Detail(codes.Internal, "INTERNAL", "internal error", "contact_operator", false)
}
