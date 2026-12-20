// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ErrAmbiguous означает, что транспорт не подтвердил исход записи.
var ErrAmbiguous = errors.New("Iori mutation outcome is unknown")

type requestError struct {
	message   string
	code      int
	ambiguous bool
	cause     error
}

func (e *requestError) Error() string { return e.message }

func (e *requestError) Unwrap() error { return e.cause }

func (e *requestError) Is(target error) bool {
	return e.ambiguous && target == ErrAmbiguous
}

func inputError(message string) error {
	return &requestError{message: message, code: 2}
}

func protocolError(message string) error {
	return &requestError{message: message, code: 1}
}

func ambiguousMutation() error {
	return &requestError{message: ErrAmbiguous.Error(), code: 10, ambiguous: true}
}

func unexpectedResponse(status int, mutation bool) error {
	if mutation {
		return ambiguousMutation()
	}
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return &requestError{message: "Iori request transport is unavailable", code: 10}
	default:
		return protocolError("invalid Iori response")
	}
}

type ChallengeKind string

const (
	ChallengeInvalidToken    ChallengeKind = "invalid_token"
	ChallengeInsufficientACR ChallengeKind = "insufficient_user_authentication"
)

type Challenge struct {
	Kind      ChallengeKind
	ACRValues []string
}

type ResponseFailure string

const (
	ResponseTransportFailure ResponseFailure = "transport"
	ResponseBodyFailure      ResponseFailure = "body"
)

// ResponseMeta содержит HTTP-статус, причину сбоя обмена, проверенную
// корреляцию и согласованные управляющие заголовки. Статус 0 означает,
// что заголовки HTTP не получены.
type ResponseMeta struct {
	HTTPStatus int
	Failure    ResponseFailure
	RequestID  string
	RetryAfter time.Duration
	Challenge  Challenge
}

var (
	correlationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	retrySeconds  = regexp.MustCompile(`^[0-9]{1,3}$`)
	acrValues     = regexp.MustCompile(`^[0-9]{1,9}( [0-9]{1,9}){0,7}$`)
)

func responseMetadata(headers http.Header, status int) ResponseMeta {
	result := ResponseMeta{HTTPStatus: status}
	if id := singleHeader(headers, "X-Request-Id"); correlationID.MatchString(id) {
		result.RequestID = id
	}
	switch status {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		if value := singleHeader(headers, "Retry-After"); retrySeconds.MatchString(value) {
			if seconds, err := strconv.Atoi(value); err == nil && seconds >= 1 && seconds <= 300 {
				result.RetryAfter = time.Duration(seconds) * time.Second
			}
		}
	case http.StatusUnauthorized:
		result.Challenge = decodeChallenge(singleHeader(headers, "WWW-Authenticate"))
	}
	return result
}

func singleHeader(headers http.Header, name string) string {
	values := headers.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func decodeChallenge(raw string) Challenge {
	const stepUp = `Bearer error="insufficient_user_authentication"`
	switch {
	case raw == `Bearer realm="iori", error="invalid_token"`:
		return Challenge{Kind: ChallengeInvalidToken}
	case raw == stepUp:
		return Challenge{Kind: ChallengeInsufficientACR}
	case strings.HasPrefix(raw, stepUp+", "):
		result := Challenge{Kind: ChallengeInsufficientACR}
		for parameter := range strings.SplitSeq(raw[len(stepUp)+2:], ", ") {
			value, ok := strings.CutPrefix(parameter, `acr_values="`)
			if !ok {
				continue
			}
			value, ok = strings.CutSuffix(value, `"`)
			if !ok || !acrValues.MatchString(value) || len(result.ACRValues) != 0 {
				return Challenge{}
			}
			result.ACRValues = strings.Fields(value)
		}
		return result
	default:
		return Challenge{}
	}
}

type FieldViolation struct {
	Field  string
	Reason string
}

// APIError содержит машинные детали Google Status, разрешённые контрактом Iori.
type APIError struct {
	HTTPStatus      int
	Code            codes.Code
	Reason          string
	NextAction      string
	Retryable       bool
	FieldViolations []FieldViolation
	ambiguous       bool
}

func (e *APIError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("Iori request failed (HTTP %d, %s)", e.HTTPStatus, e.Code)
	}
	return fmt.Sprintf("Iori request failed (HTTP %d, %s)", e.HTTPStatus, e.Reason)
}

func (e *APIError) Is(target error) bool {
	return e.ambiguous && target == ErrAmbiguous
}

const databaseRequestsImmutable = "DATABASE_REQUESTS_IMMUTABLE"

var reasonCodes = map[string]codes.Code{
	"AUTHN_REQUIRED":                  codes.Unauthenticated,
	"BAD_REQUEST":                     codes.InvalidArgument,
	"INVALID_BODY":                    codes.InvalidArgument,
	"INVALID_PRECONDITION":            codes.InvalidArgument,
	"INVALID_CURSOR":                  codes.InvalidArgument,
	"SPEC_INVALID":                    codes.InvalidArgument,
	"EVIDENCE_INVALID":                codes.InvalidArgument,
	"PAYLOAD_TOO_LARGE":               codes.InvalidArgument,
	"UNSUPPORTED_MEDIA_TYPE":          codes.InvalidArgument,
	"PROVISIONING_INCOMPLETE":         codes.FailedPrecondition,
	"BARRIER_REQUIRED":                codes.FailedPrecondition,
	"BARRIER_MISMATCH":                codes.FailedPrecondition,
	"RUN_KEY_CONFLICT":                codes.FailedPrecondition,
	databaseRequestsImmutable:         codes.FailedPrecondition,
	"IMAGE_UNAVAILABLE_TO_TARGET":     codes.FailedPrecondition,
	"REFERENCE_UNAVAILABLE_TO_TARGET": codes.FailedPrecondition,
	"OPERATION_TERMINAL":              codes.FailedPrecondition,
	"VAULT_ITEM_IN_USE":               codes.FailedPrecondition,
	"FORBIDDEN_ACTION":                codes.PermissionDenied,
	"TARGET_NOT_FOUND":                codes.NotFound,
	"REVISION_NOT_FOUND":              codes.NotFound,
	"NAME_CONFLICT":                   codes.AlreadyExists,
	"IDEMPOTENCY_CONFLICT":            codes.Aborted,
	"SPEC_CONFLICT":                   codes.Aborted,
	"ENVIRONMENT_NOT_DRAFT":           codes.Aborted,
	"ENVIRONMENT_SUSPEND_REQUIRED":    codes.Aborted,
	"ENVIRONMENT_HAS_DEPENDENCIES":    codes.Aborted,
	"ENVIRONMENT_WITHDRAWAL_REQUIRED": codes.Aborted,
	"ASSIGNMENT_CONFLICT":             codes.Aborted,
	"OBSERVATION_CONFLICT":            codes.Aborted,
	"OBSERVATION_OUT_OF_ORDER":        codes.Aborted,
	"VAULT_VERSION_CONFLICT":          codes.Aborted,
	"RESOURCE_LIMIT":                  codes.ResourceExhausted,
	"RATE_LIMITED":                    codes.ResourceExhausted,
	"DEPENDENCY_UNAVAILABLE":          codes.Unavailable,
	"INTERNAL":                        codes.Internal,
}

func parseAPIError(raw []byte, httpStatus int, challenge Challenge, mutation bool) error {
	status := new(statuspb.Status)
	if err := (protojson.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, status); err != nil ||
		status.GetCode() == int32(codes.OK) {
		return unexpectedResponse(httpStatus, mutation)
	}
	code := codes.Code(status.GetCode())
	result := &APIError{HTTPStatus: httpStatus, Code: code, ambiguous: mutation && httpStatus >= 500}
	var badRequests []*errdetails.BadRequest
	for _, detail := range status.GetDetails() {
		switch detail.GetTypeUrl() {
		case "type.googleapis.com/google.rpc.ErrorInfo":
			info := new(errdetails.ErrorInfo)
			if result.Reason != "" || detail.UnmarshalTo(info) != nil || !result.readInfo(info) {
				return unexpectedResponse(httpStatus, mutation)
			}
		case "type.googleapis.com/google.rpc.BadRequest":
			bad := new(errdetails.BadRequest)
			if detail.UnmarshalTo(bad) != nil {
				return unexpectedResponse(httpStatus, mutation)
			}
			badRequests = append(badRequests, bad)
		}
	}
	if result.Reason == "" && (code != codes.Unauthenticated || challenge.Kind != ChallengeInsufficientACR) {
		return unexpectedResponse(httpStatus, mutation)
	}

	expectedHTTPStatus := runtime.HTTPStatusFromCode(code)
	switch result.Reason {
	case "PAYLOAD_TOO_LARGE":
		expectedHTTPStatus = http.StatusRequestEntityTooLarge
	case "UNSUPPORTED_MEDIA_TYPE":
		expectedHTTPStatus = http.StatusUnsupportedMediaType
	}
	if expectedHTTPStatus != httpStatus {
		return unexpectedResponse(httpStatus, mutation)
	}
	if result.Reason == databaseRequestsImmutable {
		if len(status.GetDetails()) != 2 || len(badRequests) != 1 || !result.readDatabaseRequestsConflict(badRequests[0], mutation) {
			return unexpectedResponse(httpStatus, mutation)
		}
		return result
	}
	for _, bad := range badRequests {
		result.readViolations(bad)
	}
	return result
}

func (e *APIError) readInfo(info *errdetails.ErrorInfo) bool {
	if info.GetDomain() != apierror.Domain || reasonCodes[info.GetReason()] != e.Code {
		return false
	}
	metadata := info.GetMetadata()
	if info.GetReason() == databaseRequestsImmutable &&
		(len(metadata) != 2 || metadata["nextAction"] != "fix_input" || metadata["retryable"] != "false") {
		return false
	}
	e.Reason = info.GetReason()
	switch action := metadata["nextAction"]; action {
	case "reauthenticate", "choose_context", "request_access", "complete_registration",
		"fix_input", "reread_target", "use_new_key", "retry_same_request", "contact_operator", "contact_dependency_owner",
		"inspect_bindings", "choose_name":
		e.NextAction = action
	}
	e.Retryable = e.Reason != "RESOURCE_LIMIT" && metadata["retryable"] == "true"
	return true
}

func (e *APIError) readDatabaseRequestsConflict(bad *errdetails.BadRequest, mutation bool) bool {
	field := "/databaseRequests"
	if mutation {
		field = "/spec/databaseRequests"
	}
	violations := bad.GetFieldViolations()
	if len(violations) != 1 || violations[0].GetField() != field || violations[0].GetReason() != "CONFLICT" {
		return false
	}
	e.FieldViolations = []FieldViolation{{Field: field, Reason: "CONFLICT"}}
	return true
}

func (e *APIError) readViolations(bad *errdetails.BadRequest) {
	for _, violation := range bad.GetFieldViolations() {
		if len(e.FieldViolations) == 16 {
			return
		}
		switch reason := violation.GetReason(); reason {
		case "REQUIRED", "FORMAT", "LIMIT", "DUPLICATE", "UNKNOWN", "UNSUPPORTED", "INCOMPATIBLE", "NOT_AVAILABLE":
			if safeField(violation.GetField()) {
				e.FieldViolations = append(e.FieldViolations, FieldViolation{Field: violation.GetField(), Reason: reason})
			}
		}
	}
}

var fieldNames = func() map[string]struct{} {
	result := map[string]struct{}{"operationId": {}}
	for _, file := range []protoreflect.FileDescriptor{
		ioriv1.File_kacho_cloud_iori_v1_resources_proto,
		ioriv1.File_kacho_cloud_iori_v1_iori_service_proto,
	} {
		for i := 0; i < file.Messages().Len(); i++ {
			fields := file.Messages().Get(i).Fields()
			for j := 0; j < fields.Len(); j++ {
				result[fields.Get(j).JSONName()] = struct{}{}
			}
		}
	}
	return result
}()

func safeField(field string) bool {
	if field == "" {
		return true
	}
	path, found := strings.CutPrefix(field, "/")
	if !found || len(path) > 255 {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if _, known := fieldNames[segment]; known {
			continue
		}
		index, err := strconv.ParseUint(segment, 10, 16)
		if err != nil || strconv.FormatUint(index, 10) != segment {
			return false
		}
	}
	return true
}

// ExitCode отображает результат транспорта на коды команды Iori.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var local *requestError
	if errors.As(err, &local) {
		return local.code
	}
	var remote *APIError
	if errors.As(err, &remote) {
		switch remote.Code {
		case codes.InvalidArgument:
			return 2
		case codes.Unauthenticated:
			return 3
		case codes.PermissionDenied:
			return 4
		case codes.NotFound:
			return 5
		case codes.AlreadyExists, codes.Aborted:
			return 6
		case codes.ResourceExhausted:
			if remote.Reason == "RATE_LIMITED" {
				return 10
			}
		case codes.Unavailable:
			return 10
		}
	}
	switch {
	case errors.Is(err, ErrAmbiguous):
		return 10
	case errors.Is(err, context.Canceled):
		return 130
	case errors.Is(err, context.DeadlineExceeded):
		return 9
	default:
		return 1
	}
}
