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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeDiscoveryReauthenticatesTheExactReadAfterQuotaDenial(t *testing.T) {
	for _, role := range []string{"page", "coordinator", "slot-owner"} {
		t.Run(role, func(t *testing.T) {
			f := newTransportFixture(t, tls.RequireAndVerifyClientCert)
			request := &ioriv1.ListTargetsRequest{ProjectId: "project-a", PageSize: proto.Int32(3), PageToken: proto.String("opaque-page")}
			target := validTarget()
			target.Target.Address.ProjectId = request.ProjectId
			target.Target.Address.AccountId = "account-of-project"
			target.Target.Address.ApplicationId = "iap-0123456789abcdefg"
			page := &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{target.Target}, NextPageToken: proto.String("next-page")}
			f.reply.Store(&testReply{err: apierror.RateLimited(time.Millisecond)})
			before := testJWT(t, testClaims(audience), "before")
			after := testJWT(t, testClaims(audience), "after")
			var calls atomic.Int32
			f.config.Credential = func(context.Context) (string, error) {
				switch calls.Add(1) {
				case 1:
					return before, nil
				case 2:
					f.reply.Store(&testReply{target: target, list: page})
					return after, nil
				default:
					return "", errors.New("unexpected additional credential read")
				}
			}
			ctx := controllertarget.WithInstallationDiscoveryReadRetries(t.Context())
			var expected proto.Message = &ioriv1.GetTargetRequest{EnvironmentId: environmentID}
			method := ioriv1.InternalControllerService_GetTarget_FullMethodName
			if role == "slot-owner" {
				got, err := open(t, f.config).GetTarget(ctx, environmentID)
				if err != nil || !proto.Equal(got, target) {
					t.Fatalf("slot owner read failed: %v", err)
				}
			} else {
				reader, err := controllertarget.OpenCoordinator(f.config)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = reader.Close() })
				if role == "page" {
					expected = proto.CloneOf(request)
					method = ioriv1.InternalControllerService_ListTargets_FullMethodName
					got, err := reader.ListTargets(ctx, request)
					if err != nil || !proto.Equal(got, page) {
						t.Fatalf("page read failed: %v", err)
					}
				} else {
					got, err := reader.GetTarget(ctx, environmentID)
					if err != nil || !proto.Equal(got, target) {
						t.Fatalf("coordinator target read failed: %v", err)
					}
				}
			}
			if calls.Load() != 2 || len(f.requests) != 2 {
				t.Fatal("expected two individually authenticated reads")
			}
			for _, credential := range []string{before, after} {
				got := <-f.requests
				if got.method != method || !proto.Equal(got.request, expected) || got.otherMetadata ||
					len(got.auth) != 1 || got.auth[0] != "Bearer "+credential || got.clientURI != controllerURI {
					t.Fatal("method, scope, pagination, credential or transport identity changed")
				}
			}
		})
	}
}

func TestNativeDiscoveryQuotaExhaustionRemainsAnError(t *testing.T) {
	f := newTransportFixture(t, tls.RequireAndVerifyClientCert)
	f.reply.Store(&testReply{err: apierror.RateLimited(time.Millisecond)})
	reader, err := controllertarget.OpenCoordinator(f.config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	request := &ioriv1.ListTargetsRequest{ProjectId: "project-a"}
	ctx := controllertarget.WithInstallationDiscoveryReadRetries(t.Context())
	if _, err := reader.ListAssignedProjects(ctx, &ioriv1.ListAssignedProjectsRequest{}); status.Code(err) != codes.ResourceExhausted || len(f.requests) != 1 {
		t.Fatal("discovery retry crossed the Account quota boundary")
	}
	if _, err := reader.ListTargets(t.Context(), request); status.Code(err) != codes.ResourceExhausted || len(f.requests) != 2 {
		t.Fatal("ordinary reads unexpectedly retried")
	}
	page, err := reader.ListTargets(ctx, request)
	if page != nil || apierror.RateLimitDelay(status.Convert(err)) != time.Millisecond ||
		status.Convert(err).Message() != "private ListTargets failed" || len(f.requests) != 5 {
		t.Fatal("persistent throttle was swallowed, lost its hint, or exceeded two retries")
	}
	f.reply.Store(&testReply{err: apierror.Dependency()})
	if _, err := reader.ListTargets(ctx, request); status.Code(err) != codes.Unavailable || len(f.requests) != 6 {
		t.Fatal("retried a dependency error")
	}
}
