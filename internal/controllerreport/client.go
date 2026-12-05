// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package controllerreport submits assignment barriers and status observations
// from an external controller to the private Iori listener.
package controllerreport

import (
	"context"
	"regexp"
	"time"
	"unicode/utf8"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	environmentID  = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	applicationID  = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	idempotencyKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$`)
)

// Config binds an external controller to the private Iori listener.
type Config = controllertransport.Config

// Client submits reports only when explicitly called. The controller owns
// report contents, sequence numbers, idempotency keys and any retries.
type Client struct {
	conn         *grpc.ClientConn
	reports      ioriv1.InternalControllerServiceClient
	controllerID string
	timeout      time.Duration
}

// Open configures a pinned connection for the private report RPCs.
func Open(cfg Config) (*Client, error) {
	conn, err := controllertransport.Open(cfg, controllertransport.WriteReports)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, reports: ioriv1.NewInternalControllerServiceClient(conn),
		controllerID: cfg.ControllerID, timeout: cfg.Timeout}, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error { return c.conn.Close() }

// ReportAssignmentBarrier returns the activation receipt in the original Operation.
func (c *Client) ReportAssignmentBarrier(ctx context.Context, request *ioriv1.ReportAssignmentBarrierRequest,
	key string) (*operation.Operation, error) {
	barrier := request.GetBarrier()
	if barrier == nil {
		return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/barrier", "REQUIRED", "provide an assignment barrier")
	}
	ctx, cancel, err := c.reportContext(ctx, request.GetEnvironmentId(), key)
	if err != nil {
		return nil, err
	}
	defer cancel()
	op, err := c.reports.ReportAssignmentBarrier(ctx, request)
	if err := reportError(ctx, err); err != nil {
		return nil, err
	}
	receipt := new(ioriv1.BarrierReceipt)
	if !c.decodeReceipt(op, receipt) || !matchesReceipt(op, receipt.GetAddress(), receipt.GetCommittedAt(), request.GetEnvironmentId()) ||
		receipt.GetAssignmentGeneration() <= 0 || receipt.GetAssignmentGeneration() != barrier.GetAssignmentGeneration() ||
		receipt.GetResult() != "activated" {
		return nil, status.Error(codes.DataLoss, "private Iori returned an invalid assignment barrier receipt")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return op, nil
}

// ReportStatus returns the accepted observation receipt in the original Operation.
func (c *Client) ReportStatus(ctx context.Context, request *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
	report := request.GetReport()
	if report == nil {
		return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/report", "REQUIRED", "provide a status report")
	}
	ctx, cancel, err := c.reportContext(ctx, request.GetEnvironmentId(), key)
	if err != nil {
		return nil, err
	}
	defer cancel()
	op, err := c.reports.ReportStatus(ctx, request)
	if err := reportError(ctx, err); err != nil {
		return nil, err
	}
	receipt := new(ioriv1.StatusReceipt)
	if !c.decodeReceipt(op, receipt) || !matchesReceipt(op, receipt.GetAddress(), receipt.GetCommittedAt(), request.GetEnvironmentId()) ||
		receipt.GetAssignmentGeneration() <= 0 || receipt.GetAssignmentGeneration() != report.GetAssignmentGeneration() ||
		receipt.GetSpecRevision() <= 0 || receipt.GetSpecRevision() != report.GetSpecRevision() ||
		receipt.GetSequence() <= 0 || receipt.GetSequence() != report.GetSequence() ||
		(receipt.GetResult() != "accepted" && receipt.GetResult() != "accepted_history") {
		return nil, status.Error(codes.DataLoss, "private Iori returned an invalid status receipt")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return op, nil
}

func (c *Client) reportContext(ctx context.Context, environment, key string) (context.Context, context.CancelFunc, error) {
	if !environmentID.MatchString(environment) {
		return nil, nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	if !idempotencyKey.MatchString(key) {
		return nil, nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide a valid idempotency key")
	}
	if c == nil || c.reports == nil {
		return nil, nil, status.Error(codes.Unavailable, "private controller report client unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	ctx = metadata.NewIncomingContext(ctx, nil)
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("idempotency-key", key))
	return ctx, cancel, nil
}

func reportError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return nil
	}
	// Preserve Iori's typed status details for the controller's retry and access
	// decisions, while keeping transport error text out of the caller's logs.
	failure := status.Convert(err).Proto()
	failure.Message = "private Iori report failed"
	return status.FromProto(failure).Err()
}

func (c *Client) decodeReceipt(op *operation.Operation, receipt proto.Message) bool {
	response := op.GetResponse()
	return op.GetDone() && ids.IsValid(op.GetId(), "ior") && op.GetMetadata() == nil &&
		op.GetPrincipalType() == "service_account" && op.GetPrincipalId() == c.controllerID && op.GetCreatedBy() == c.controllerID &&
		op.GetPrincipalDisplayName() == "" && utf8.RuneCountInString(op.GetDescription()) <= 256 &&
		response.GetTypeUrl() == "type.googleapis.com/"+string(receipt.ProtoReflect().Descriptor().FullName()) &&
		response.UnmarshalTo(receipt) == nil
}

func matchesReceipt(op *operation.Operation, address *ioriv1.EnvironmentAddress, committedAt *timestamppb.Timestamp, environment string) bool {
	// The controller's credential Account and the registered Environment's
	// Account are separate server-authorized coordinates.
	return address.GetEnvironmentId() == environment && applicationID.MatchString(address.GetApplicationId()) &&
		jwsv1.ValidID(address.GetAccountId()) && jwsv1.ValidID(address.GetProjectId()) && committedAt.CheckValid() == nil &&
		proto.Equal(committedAt, op.GetCreatedAt()) && proto.Equal(committedAt, op.GetModifiedAt())
}
