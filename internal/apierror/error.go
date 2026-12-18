// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apierror

import (
	"errors"
	"strconv"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

const Domain = "iori.kacho.cloud"

const MaxRetryDelay = 300 * time.Second

const (
	rateLimitedReason = "RATE_LIMITED"
	rateLimitedAction = "retry_same_request"
	errorInfoTypeURL  = "type.googleapis.com/google.rpc.ErrorInfo"
	retryInfoTypeURL  = "type.googleapis.com/google.rpc.RetryInfo"
)

type clientError struct{ status *status.Status }

func (e *clientError) Error() string              { return e.status.Err().Error() }
func (e *clientError) GRPCStatus() *status.Status { return e.status }

// Exposed returns only an error classified by this package. Returning the
// original classified value strips messages added by wrapping errors.
func Exposed(err error) error {
	var dependency *dependencyFailure
	if errors.As(err, &dependency) && dependency != nil {
		return dependency
	}
	var classified *clientError
	if errors.As(err, &classified) && classified != nil {
		return classified
	}
	return nil
}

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
		return &clientError{status.New(codes.Internal, "internal error")}
	}
	return &clientError{result}
}

// IsAssignmentConflict recognizes only the exact private conflict detail.
// Callers must also verify the RPC and the operation eligible for a fresh read.
func IsAssignmentConflict(failure *status.Status) bool {
	if failure == nil || failure.Code() != codes.Aborted {
		return false
	}
	details := failure.Details()
	if len(details) != 1 {
		return false
	}
	info, ok := details[0].(*errdetails.ErrorInfo)
	return ok && info.GetDomain() == Domain && info.GetReason() == "ASSIGNMENT_CONFLICT" &&
		len(info.ProtoReflect().GetUnknown()) == 0 && len(info.GetMetadata()) == 2 &&
		info.GetMetadata()["nextAction"] == "reread_target" && info.GetMetadata()["retryable"] == "false"
}

func Field(code codes.Code, reason, field, violationReason, message string) error {
	base := status.Convert(Detail(code, reason, message, "fix_input", false))
	result, err := base.WithDetails(&errdetails.BadRequest{
		FieldViolations: []*errdetails.BadRequest_FieldViolation{{
			Field: field, Reason: violationReason, Description: message,
		}},
	})
	if err != nil {
		return &clientError{status.New(codes.Internal, "internal error")}
	}
	return &clientError{result}
}

func Authentication() error {
	result, err := status.New(codes.Unauthenticated, "authentication failed").WithDetails(&errdetails.ErrorInfo{
		Domain: Domain, Reason: "AUTHN_REQUIRED",
	})
	if err != nil {
		return &clientError{status.New(codes.Internal, "internal error")}
	}
	return &clientError{result}
}

// InsufficientAuthentication is used after a valid user credential falls short
// of the route's required level and the ceremony is available.
func InsufficientAuthentication() error {
	return &clientError{status.New(codes.Unauthenticated, "authentication level is insufficient")}
}

func Dependency() error {
	return &clientError{dependencyStatus}
}

func RateLimited(delay time.Duration) error {
	base := status.Convert(Detail(codes.ResourceExhausted, rateLimitedReason, "request rate limit exceeded", rateLimitedAction, true))
	st, err := base.WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(min(delay, MaxRetryDelay))})
	if err != nil {
		return Internal()
	}
	return &clientError{st}
}

// RateLimitDelay returns the delay only for the exact Iori RateLimited signal.
func RateLimitDelay(failure *status.Status) time.Duration {
	if failure == nil || failure.Code() != codes.ResourceExhausted {
		return 0
	}
	wire := failure.Proto()
	details := wire.GetDetails()
	if len(details) != 2 || len(wire.ProtoReflect().GetUnknown()) != 0 {
		return 0
	}
	errorDetail, retryDetail := details[0], details[1]
	if errorDetail.GetTypeUrl() == retryInfoTypeURL {
		errorDetail, retryDetail = retryDetail, errorDetail
	}
	if errorDetail.GetTypeUrl() != errorInfoTypeURL || retryDetail.GetTypeUrl() != retryInfoTypeURL ||
		len(errorDetail.ProtoReflect().GetUnknown()) != 0 || len(retryDetail.ProtoReflect().GetUnknown()) != 0 {
		return 0
	}

	var info errdetails.ErrorInfo
	// Size also detects wire fields discarded during decoding, including unknown metadata entry fields.
	if errorDetail.UnmarshalTo(&info) != nil || len(info.ProtoReflect().GetUnknown()) != 0 ||
		proto.Size(&info) != len(errorDetail.GetValue()) || info.GetDomain() != Domain || info.GetReason() != rateLimitedReason {
		return 0
	}
	metadata := info.GetMetadata()
	if len(metadata) != 2 || metadata["retryable"] != "true" || metadata["nextAction"] != rateLimitedAction {
		return 0
	}
	var retry errdetails.RetryInfo
	if retryDetail.UnmarshalTo(&retry) != nil || len(retry.ProtoReflect().GetUnknown()) != 0 ||
		proto.Size(&retry) != len(retryDetail.GetValue()) {
		return 0
	}
	delay := retry.GetRetryDelay()
	if delay.CheckValid() != nil || len(delay.ProtoReflect().GetUnknown()) != 0 {
		return 0
	}
	wait := delay.AsDuration()
	if wait <= 0 || wait > MaxRetryDelay {
		return 0
	}
	return wait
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
