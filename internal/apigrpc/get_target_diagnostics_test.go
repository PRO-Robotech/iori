// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const diagnosticSensitive = "fixture-private-value"

func TestPrivateGetTargetFailureDiagnostics(t *testing.T) {
	known := apierror.DependencyFor(apierror.SourceWALAuthority, errors.New(diagnosticSensitive))
	unknown := apierror.DependencyFor(diagnosticSensitive, errors.New(diagnosticSensitive))
	for _, test := range []struct {
		name, stage, source     string
		verifyErr, handlerErr   error
		closed, expired, cancel bool
		otherMethod             bool
		wantHandler             bool
	}{
		{name: "server closed", closed: true, stage: "accepting", source: "unknown"},
		{name: "verification failed", verifyErr: known, stage: "verify", source: "wal_authority"},
		{name: "deadline before handler", expired: true, stage: "deadline_before_handler", source: "unknown"},
		{name: "handler failed", handlerErr: fmt.Errorf("%s: %w", diagnosticSensitive, known),
			stage: "handler", source: "wal_authority", wantHandler: true},
		{name: "unknown dependency source", handlerErr: unknown, stage: "handler", source: "unknown", wantHandler: true},
		{name: "context ends in handler", cancel: true, stage: "deadline_after_handler", source: "unknown", wantHandler: true},
		{name: "another RPC", handlerErr: known, otherMethod: true, wantHandler: true},
		{name: "success", wantHandler: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			logs := captureTargetDiagnostics(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.expired {
				expired, release := context.WithDeadlineCause(ctx, time.Now().Add(-time.Minute), errors.New(diagnosticSensitive))
				defer release()
				ctx = expired
			}
			cert := &x509.Certificate{NotAfter: time.Now().Add(time.Hour), Subject: pkix.Name{CommonName: diagnosticSensitive}}
			tlsState := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
			ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tlsState}})
			headers := metadata.Pairs("authorization", "Bearer "+diagnosticSensitive, "x-request-id", diagnosticSensitive)
			ctx = metadata.NewIncomingContext(ctx, headers)
			stream := &targetDiagnosticStream{}
			ctx = grpc.NewContextWithServerTransportStream(ctx, stream)
			method := ioriv1.InternalControllerService_GetTarget_FullMethodName
			if test.otherMethod {
				method = ioriv1.InternalControllerService_ListTargets_FullMethodName
			}
			verify := targetDiagnosticVerifier(func() (access.Actor, error) {
				return access.Actor{SubjectID: "service_account:" + diagnosticSensitive, ClientID: diagnosticSensitive,
					ExpiresAt: time.Now().Add(time.Minute)}, test.verifyErr
			})
			called := false
			handler := func(context.Context, any) (any, error) {
				called = true
				if test.cancel {
					cancel()
				}
				return &ioriv1.ControllerTarget{}, test.handlerErr
			}
			interceptor := admit(verify, func() bool { return !test.closed })
			request := &ioriv1.GetTargetRequest{EnvironmentId: diagnosticSensitive}
			_, err := interceptor(ctx, request, &grpc.UnaryServerInfo{FullMethod: method}, handler)
			if called != test.wantHandler {
				t.Fatalf("handler called = %t, want %t", called, test.wantHandler)
			}
			if test.stage != "" || test.otherMethod {
				assertStatus(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
			} else if err != nil {
				t.Fatalf("successful GetTarget returned %v", err)
			}
			if test.stage != "" {
				assertTargetDiagnostic(t, logs, stream.requestID, test.stage, "Unavailable", test.source, "dependency_unavailable")
			} else if len(logs) != 0 {
				t.Fatal("logged a successful request or an unrelated RPC")
			}
		})
	}
}

func TestPrivateGetTargetPreservesTypedConflictOnWire(t *testing.T) {
	const message = "environment assignment base changed"
	correct := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", message, "reread_target", false)
	wrongReason := apierror.Detail(codes.Aborted, "SPEC_CONFLICT", message, "reread_target", false)
	wrongAction := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", message, diagnosticSensitive, false)
	retryable := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", message, "reread_target", true)
	foreign, err := status.New(codes.Aborted, diagnosticSensitive).WithDetails(&errdetails.ErrorInfo{
		Domain: diagnosticSensitive, Reason: "ASSIGNMENT_CONFLICT",
		Metadata: map[string]string{"nextAction": "reread_target", "retryable": "false"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, reason string
		err, want    error
	}{
		{"exact conflict", "assignment_conflict", fmt.Errorf("%s: %w", diagnosticSensitive, correct), correct},
		{"other reason", "rpc_failure", wrongReason, wrongReason},
		{"other action", "rpc_failure", wrongAction, wrongAction},
		{"retryable conflict", "rpc_failure", retryable, retryable},
		{"foreign conflict", "rpc_failure", foreign.Err(), apierror.Internal()},
		{"bare Aborted", "rpc_failure", status.Error(codes.Aborted, diagnosticSensitive), apierror.Internal()},
	}
	byEnvironment := make(map[string]error, len(tests))
	for _, test := range tests {
		byEnvironment[diagnosticSensitive+test.name] = test.err
	}
	logs := captureTargetDiagnostics(t)
	fixture := newReportListener(t, &targetDiagnosticController{errors: byEnvironment})
	client := ioriv1.NewInternalControllerServiceClient(fixture.dial(t))
	ctx := metadata.AppendToOutgoingContext(reportContext(t), "x-request-id", diagnosticSensitive)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var header metadata.MD
			request := &ioriv1.GetTargetRequest{EnvironmentId: diagnosticSensitive + test.name}
			response, err := client.GetTarget(ctx, request, grpc.Header(&header))
			want := status.Convert(test.want)
			assertTargetWireStatus(t, response, err, want)
			assertTargetDiagnostic(t, logs, requestIDFrom(t, header), "handler", want.Code().String(), "unknown", test.reason)
		})
	}
}

func TestPrivateGetTargetPreservesRateLimitOnWire(t *testing.T) {
	rateLimited := apierror.RateLimited(1500 * time.Millisecond)
	zeroDelay := apierror.RateLimited(0)
	missingRetry := apierror.Detail(codes.ResourceExhausted, "RATE_LIMITED", diagnosticSensitive, "retry_same_request", true)
	hardLimit := apierror.Detail(codes.ResourceExhausted, "RESOURCE_LIMIT", diagnosticSensitive, "contact_operator", false)
	foreign := status.Convert(rateLimited).Proto()
	foreign.Message = diagnosticSensitive
	foreign.Details[0].TypeUrl = "foreign.example/google.rpc.ErrorInfo"
	tests := []struct {
		name, reason string
		err, want    error
	}{
		{"Iori quota", "rate_limited", fmt.Errorf("%s: %w", diagnosticSensitive, rateLimited), rateLimited},
		{"zero delay", "rpc_failure", zeroDelay, zeroDelay},
		{"missing RetryInfo", "rpc_failure", missingRetry, missingRetry},
		{"hard limit", "rpc_failure", hardLimit, hardLimit},
		{"foreign quota", "rpc_failure", status.FromProto(foreign).Err(), apierror.Internal()},
		{"message only", "rpc_failure", status.Error(codes.ResourceExhausted, rateLimited.Error()), apierror.Internal()},
	}
	byEnvironment := make(map[string]error, len(tests))
	for _, tt := range tests {
		byEnvironment[diagnosticSensitive+tt.name] = tt.err
	}
	logs := captureTargetDiagnostics(t)
	fixture := newReportListener(t, &targetDiagnosticController{errors: byEnvironment})
	client := ioriv1.NewInternalControllerServiceClient(fixture.dial(t))
	ctx := metadata.AppendToOutgoingContext(reportContext(t), "x-request-id", diagnosticSensitive)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var header metadata.MD
			request := &ioriv1.GetTargetRequest{EnvironmentId: diagnosticSensitive + tt.name}
			response, err := client.GetTarget(ctx, request, grpc.Header(&header))
			want := status.Convert(tt.want)
			assertTargetWireStatus(t, response, err, want)
			assertTargetDiagnostic(t, logs, requestIDFrom(t, header), "handler", want.Code().String(), "unknown", tt.reason)
		})
	}
}

// ErrorInfo.Metadata is a map. Its protobuf wire order can differ between
// independently constructed errors, even when the full contract is identical.
func assertTargetWireStatus(t *testing.T, response *ioriv1.ControllerTarget, err error, want *status.Status) {
	t.Helper()
	got, expected := status.Convert(err).Proto(), want.Proto()
	if response != nil || got == nil || len(got.Details) != len(expected.Details) {
		t.Fatal("unexpected GetTarget response or detail count")
	}
	for i, detail := range expected.Details {
		left, leftErr := got.Details[i].UnmarshalNew()
		right, rightErr := detail.UnmarshalNew()
		if leftErr != nil || rightErr != nil || !proto.Equal(left, right) {
			t.Fatalf("GetTarget error detail %d changed", i)
		}
		got.Details[i].Value, detail.Value = nil, nil
	}
	if !proto.Equal(got, expected) {
		t.Fatal("GetTarget status or detail envelope changed")
	}
}

type targetDiagnosticVerifier func() (access.Actor, error)

func (v targetDiagnosticVerifier) VerifyController(context.Context, *x509.Certificate, string) (access.Actor, error) {
	return v()
}

type targetDiagnosticStream struct {
	grpc.ServerTransportStream
	requestID string
}

func (s *targetDiagnosticStream) SetHeader(header metadata.MD) error {
	s.requestID = header.Get("x-request-id")[0]
	return nil
}

type targetDiagnosticController struct {
	ioriv1.UnimplementedInternalControllerServiceServer
	errors map[string]error
}

func (c *targetDiagnosticController) GetTarget(_ context.Context, request *ioriv1.GetTargetRequest,
) (*ioriv1.ControllerTarget, error) {
	return nil, c.errors[request.GetEnvironmentId()]
}

type targetDiagnosticRecords chan []byte

func (r targetDiagnosticRecords) Write(data []byte) (int, error) {
	r <- bytes.Clone(data)
	return len(data), nil
}

func captureTargetDiagnostics(t *testing.T) targetDiagnosticRecords {
	t.Helper()
	previous := slog.Default()
	records := make(targetDiagnosticRecords, 16)
	slog.SetDefault(slog.New(slog.NewJSONHandler(records, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return records
}

func assertTargetDiagnostic(t *testing.T, records targetDiagnosticRecords, requestID, stage, code, source, reason string,
) {
	t.Helper()
	if len(records) != 1 {
		t.Fatalf("got %d diagnostic records, want one", len(records))
	}
	raw := <-records
	if requestID == "" || bytes.Contains(raw, []byte(requestID)) || bytes.Contains(raw, []byte(diagnosticSensitive)) {
		t.Fatal("diagnostic included sensitive data or the request ID fixture was missing")
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"msg": "Iori private GetTarget failed", "level": "WARN", "stage": stage,
		"code": code, "source": source, "reason": reason}
	if len(record) != len(want)+1 || record["time"] == nil {
		t.Fatal("diagnostic has missing or unapproved fields")
	}
	for key, value := range want {
		if record[key] != value {
			t.Errorf("diagnostic has the wrong %s, want %q", key, value)
		}
	}
}
