// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"log/slog"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type getTargetFailureStage string

const (
	targetFailureHeader         getTargetFailureStage = "header"
	targetFailureAccepting      getTargetFailureStage = "accepting"
	targetFailureVerify         getTargetFailureStage = "verify"
	targetFailureBeforeDeadline getTargetFailureStage = "deadline_before_handler"
	targetFailureRequest        getTargetFailureStage = "request"
	targetFailureHandler        getTargetFailureStage = "handler"
	targetFailureAfterDeadline  getTargetFailureStage = "deadline_after_handler"
)

func logGetTargetFailure(method string, stage getTargetFailureStage, cause, wireErr error) error {
	if method != ioriv1.InternalControllerService_GetTarget_FullMethodName {
		return wireErr
	}
	failure := status.Convert(wireErr)
	code := failure.Code()
	if code > codes.Unauthenticated {
		code = codes.Unknown
	}
	// Only fixed values reach the log. The unredacted error is used solely
	// to extract an allowlisted dependency source before it is discarded.
	slog.Warn("Iori private GetTarget failed", "stage", string(stage), "code", code.String(),
		"source", getTargetFailureSource(cause), "reason", getTargetFailureReason(failure))
	return wireErr
}

func getTargetFailureSource(cause error) string {
	source := apierror.SourceOf(cause)
	switch source {
	case apierror.SourceKaname, apierror.SourceOCIResolver, apierror.SourceRouteResolver, apierror.SourceDatabaseResolver,
		apierror.SourcePostgreSQL, apierror.SourceStorageCapacity, apierror.SourceWALAuthority,
		apierror.SourceVictoriaMetrics, apierror.SourceVictoriaLogs:
		return string(source)
	default:
		return "unknown"
	}
}

func getTargetFailureReason(failure *status.Status) string {
	switch failure.Code() {
	case codes.Unavailable:
		return "dependency_unavailable"
	case codes.Aborted:
		details := failure.Details()
		if len(details) != 1 {
			break
		}
		info, ok := details[0].(*errdetails.ErrorInfo)
		if ok && info.GetDomain() == apierror.Domain && info.GetReason() == "ASSIGNMENT_CONFLICT" &&
			len(info.ProtoReflect().GetUnknown()) == 0 && len(info.GetMetadata()) == 2 &&
			info.GetMetadata()["nextAction"] == "reread_target" && info.GetMetadata()["retryable"] == "false" {
			return "assignment_conflict"
		}
	}
	return "rpc_failure"
}
