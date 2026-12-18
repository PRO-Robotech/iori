// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget_test

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestManagedHTTPSReadRetryUsesSameTargetAndFreshCredential(t *testing.T) {
	for _, coordinator := range []bool{false, true} {
		name := "owner"
		if coordinator {
			name = "coordinator"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
			first := testJWT(t, testClaims(audience), "first")
			second := testJWT(t, testClaims(audience), "second")
			fixture.reply.Store(&testReply{err: apierror.RateLimited(time.Millisecond)})
			var reads atomic.Int32
			fixture.config.Credential = func(context.Context) (string, error) {
				switch reads.Add(1) {
				case 1:
					return first, nil
				case 2:
					fixture.reply.Store(&testReply{target: validTarget()})
					return second, nil
				default:
					return "", errors.New("unexpected controller credential read")
				}
			}
			var getTarget func(context.Context, string) (*ioriv1.ControllerTarget, error)
			if coordinator {
				client, err := controllertarget.OpenCoordinator(fixture.config)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = client.Close() })
				getTarget = client.GetTarget
			} else {
				getTarget = open(t, fixture.config).GetTarget
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			ctx = controllertarget.WithManagedHTTPSReadRetries(ctx, environmentID)
			target, err := getTarget(ctx, environmentID)
			if err != nil || target.GetTarget().GetAddress().GetEnvironmentId() != environmentID ||
				len(fixture.requests) != 2 || reads.Load() != 2 {
				t.Fatalf("managed HTTPS target read failed or used the wrong number of RPCs: %v", err)
			}
			for _, token := range []string{first, second} {
				got := <-fixture.requests
				request, ok := got.request.(*ioriv1.GetTargetRequest)
				if !ok || got.method != ioriv1.InternalControllerService_GetTarget_FullMethodName ||
					request.GetEnvironmentId() != environmentID ||
					len(got.auth) != 1 || got.auth[0] != "Bearer "+token {
					t.Fatal("retry changed the private method, target or controller credential")
				}
			}
		})
	}
}

func TestManagedHTTPSReadRetryIsOptInAndBounded(t *testing.T) {
	quota := apierror.RateLimited(time.Millisecond)
	withDetails := func(domain, reason, action, retryable string, delay *durationpb.Duration) error {
		failure, err := status.New(codes.ResourceExhausted, "peer diagnostic").WithDetails(
			&errdetails.ErrorInfo{Domain: domain, Reason: reason, Metadata: map[string]string{"nextAction": action, "retryable": retryable}},
			&errdetails.RetryInfo{RetryDelay: delay},
		)
		if err != nil {
			t.Fatal(err)
		}
		return failure.Err()
	}
	tests := []struct {
		name, scope  string
		limit        time.Duration
		rpcLimit     time.Duration
		reply        error
		wantRequests int
	}{
		{name: "opted out", limit: 2 * time.Second, reply: quota, wantRequests: 1},
		{name: "unbounded caller", scope: environmentID, reply: quota, wantRequests: 1},
		{name: "another environment", scope: "ien-123456789abcdefgh", limit: 2 * time.Second, reply: quota, wantRequests: 1},
		{name: "caller deadline", scope: environmentID, limit: time.Second, reply: apierror.RateLimited(2 * time.Second), wantRequests: 1},
		{name: "transport deadline", scope: environmentID, limit: 3 * time.Second, rpcLimit: time.Second, reply: apierror.RateLimited(2 * time.Second), wantRequests: 1},
		{name: "dependency unavailable", scope: environmentID, limit: time.Second, reply: apierror.Dependency(), wantRequests: 1},
		{name: "missing quota details", scope: environmentID, limit: time.Second, reply: status.Error(codes.ResourceExhausted, "peer diagnostic"), wantRequests: 1},
		{name: "missing retry hint", scope: environmentID, limit: time.Second, reply: apierror.Detail(codes.ResourceExhausted, "RATE_LIMITED", "peer diagnostic", "retry_same_request", true), wantRequests: 1},
		{name: "other authority", scope: environmentID, limit: time.Second, reply: withDetails("example.test", "RATE_LIMITED", "retry_same_request", "true", durationpb.New(time.Millisecond)), wantRequests: 1},
		{name: "other reason", scope: environmentID, limit: time.Second, reply: withDetails(apierror.Domain, "OTHER_LIMIT", "retry_same_request", "true", durationpb.New(time.Millisecond)), wantRequests: 1},
		{name: "other action", scope: environmentID, limit: time.Second, reply: withDetails(apierror.Domain, "RATE_LIMITED", "verify_access", "true", durationpb.New(time.Millisecond)), wantRequests: 1},
		{name: "retry disabled", scope: environmentID, limit: time.Second, reply: withDetails(apierror.Domain, "RATE_LIMITED", "retry_same_request", "false", durationpb.New(time.Millisecond)), wantRequests: 1},
		{name: "invalid delay", scope: environmentID, limit: time.Second, reply: withDetails(apierror.Domain, "RATE_LIMITED", "retry_same_request", "true", &durationpb.Duration{Nanos: 1_000_000_000}), wantRequests: 1},
		{name: "zero delay", scope: environmentID, limit: time.Second, reply: apierror.RateLimited(0), wantRequests: 1},
		{name: "attempt limit", scope: environmentID, limit: time.Second, reply: quota, wantRequests: 3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
			fixture.reply.Store(&testReply{err: test.reply})
			if test.rpcLimit > 0 {
				fixture.config.Timeout = test.rpcLimit
			}
			client := open(t, fixture.config)
			ctx := t.Context()
			if test.limit > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, test.limit)
				defer cancel()
			}
			if test.scope != "" {
				ctx = controllertarget.WithManagedHTTPSReadRetries(ctx, test.scope)
			}
			_, err := client.GetTarget(ctx, environmentID)
			result := status.Convert(err)
			if result.Code() != status.Code(test.reply) || result.Message() != "private GetTarget failed" ||
				len(result.Details()) != 0 || len(fixture.requests) != test.wantRequests {
				t.Fatalf("unexpected target result %v or RPC count %d", err, len(fixture.requests))
			}
		})
	}
}

func TestManagedHTTPSReadRetryKeepsCoordinatorDetailsAndDoesNotRetryDiscovery(t *testing.T) {
	fixture := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	fixture.reply.Store(&testReply{err: apierror.RateLimited(time.Millisecond)})
	client, err := controllertarget.OpenCoordinator(fixture.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ctx = controllertarget.WithManagedHTTPSReadRetries(ctx, environmentID)

	_, getErr := client.GetTarget(ctx, environmentID)
	result := status.Convert(getErr)
	if result.Code() != codes.ResourceExhausted || result.Message() != "private GetTarget failed" ||
		len(result.Details()) != 2 || len(fixture.requests) != 3 {
		t.Fatalf("unexpected coordinator target result %v or RPC count %d", getErr, len(fixture.requests))
	}
	_, listErr := client.ListTargets(ctx, &ioriv1.ListTargetsRequest{ProjectId: "project-a"})
	_, projectsErr := client.ListAssignedProjects(ctx, &ioriv1.ListAssignedProjectsRequest{})
	if status.Code(listErr) != codes.ResourceExhausted || status.Code(projectsErr) != codes.ResourceExhausted ||
		len(fixture.requests) != 5 {
		t.Fatalf("discovery changed under a managed HTTPS read context: %v %v, %d RPCs", listErr, projectsErr, len(fixture.requests))
	}
}
