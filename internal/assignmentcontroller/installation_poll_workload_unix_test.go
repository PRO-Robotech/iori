//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeInstallationDiscoveryRequiresAvailableActiveTargets(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	builds, releases, provisions := f.builds.Load(), f.releases.Load(), f.provisions
	f.open()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		targetUnavailable := status.Error(codes.Unavailable, "fixture active target exchange unavailable")
		f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			return nil, targetUnavailable
		}
		var failed int
		if err := f.controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
			if err != targetUnavailable {
				t.Errorf("accepted an unverified active target: %v", err)
			}
			failed++
			cancel()
		}); err != nil {
			t.Fatal(err)
		}
		if failed != 1 {
			t.Fatalf("expected an unavailable discovery, got %d events", failed)
		}
	})
	if f.builds.Load() != builds || f.releases.Load() != releases || f.provisions != provisions || f.posts.Load() != 1 {
		t.Fatal("an unavailable target reached its installed owner or native creation")
	}
}

func TestNativeInstallationDiscoveryRequiresExactActiveOwnerReadback(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	f.open()
	candidate := targetCandidate{summary: proto.CloneOf(f.live.GetTarget()), foreign: true}
	if err := f.controller.confirmNativeDiscovery(t.Context(), candidate, nil); err != nil {
		t.Fatalf("exact active owner did not confirm discovery: %v", err)
	}
	var ownerReads int
	f.factory.Build = func(ctx context.Context, scope ownercontrol.Scope, component string,
		identity kubeobserve.ProfileIdentityQuery,
	) (InstallationWorkloadEnrollment, error) {
		prepared, err := f.build(ctx, scope, component, identity)
		if err != nil {
			return prepared, err
		}
		prepared.Owner.Transport = installationOwnerTestTransport(func(context.Context, []byte) ([]byte, int, error) {
			ownerReads++
			return nil, 503, nil
		})
		return prepared, nil
	}
	f.open()
	if err := f.controller.confirmNativeDiscovery(t.Context(), candidate, nil); err == nil || !strings.Contains(err.Error(), "HTTP 503") || ownerReads != 1 {
		t.Fatalf("successful GetTarget without checked owner evidence was considered ready: %v, reads=%d", err, ownerReads)
	}
}

func TestNativeInstallationDiscoveryIsolatesEffect503AndRechecksRevocation(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)

	var effects atomic.Int32
	f.open()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := time.Now()
		revoked := status.Error(codes.PermissionDenied, "fixture active target authorization revoked")
		var mu sync.Mutex
		var discovery context.Context
		workerReads := make(map[context.Context]int)
		list := f.reader.list
		f.reader.list = func(ctx context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
			mu.Lock()
			discovery = ctx
			mu.Unlock()
			return list(ctx, request)
		}
		f.reader.get = func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
			mu.Lock()
			defer mu.Unlock()
			if ctx == discovery {
				if time.Since(started) >= installationDiscoveryRefresh {
					return nil, revoked
				}
			} else {
				workerReads[ctx]++
				if workerReads[ctx] == 3 {
					// Enrollment read and recheck succeeded. Fail the
					// effect's independent current-target check.
					effects.Add(1)
					return nil, status.Error(codes.Unavailable, "fixture effect preflight 503")
				}
			}
			return proto.CloneOf(f.live), nil
		}
		var ready, unready []time.Duration
		if err := f.controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
			switch err {
			case nil:
				ready = append(ready, time.Since(started))
			case revoked:
				unready = append(unready, time.Since(started))
				cancel()
			default:
				t.Errorf("target effect poisoned discovery: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ready, []time.Duration{0}) || !slices.Equal(unready, []time.Duration{installationDiscoveryRefresh}) ||
			effects.Load() < 1 {
			t.Fatalf("readiness %v, failed discovery %v, target 503 calls %d", ready, unready, effects.Load())
		}
	})
}

func TestInstallationReadinessSerializesPendingIdentityProvisioning(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	synctest.Test(t, func(t *testing.T) {
		pending := targetCandidate{summary: proto.CloneOf(f.live.GetTarget()), foreign: true}
		claimedActive := targetCandidate{summary: proto.CloneOf(pending.summary), foreign: true}
		claimedActive.summary.Mode = activeMode
		preparations := make(chan func(), 1)
		if err := f.controller.validateInstallationCandidate(t.Context(), claimedActive, preparations); !errors.Is(err, errTargetChanged) {
			t.Fatalf("active listing with a live pending assignment: %v", err)
		}
		finished := make(chan error)
		go func() {
			finished <- f.controller.validateInstallationCandidate(t.Context(), pending, preparations)
		}()
		prepare := <-preparations
		if f.provisions != 0 || f.builds.Load() != 0 {
			t.Fatal("discovery started provisioning outside the effects worker")
		}
		prepare()
		if err := <-finished; err != nil || f.provisions != 1 || f.builds.Load() != 1 || f.releases.Load() != 1 || f.posts.Load() != 0 {
			t.Fatalf("pending preparation error %v, provisions %d, builds %d, releases %d, creates %d",
				err, f.provisions, f.builds.Load(), f.releases.Load(), f.posts.Load())
		}
	})
}

func TestNativeInstallationDiscoveryRestartsOnlyForAnActiveRevision(t *testing.T) {
	conflict := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "environment assignment base changed", "reread_target", false)
	revoked := status.Error(codes.PermissionDenied, "fixture grant revoked")
	wrongDomain, err := status.New(codes.Aborted, "same reason from another domain").WithDetails(&errdetails.ErrorInfo{
		Domain: "foreign.example", Reason: "ASSIGNMENT_CONFLICT",
		Metadata: map[string]string{"nextAction": "reread_target", "retryable": "false"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongAction := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "different action", "retry_same_request", false)
	retryable := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "retryable abort", "reread_target", true)
	for _, tc := range []struct {
		name         string
		opening      error
		nextGet      error
		changeTarget func(*ioriv1.ControllerTarget)
		changeList   func(*ioriv1.ControllerTargetSummary) *ioriv1.ControllerTargetSummary
		ownerUID     string
		ownerError   error
		deadline     bool
		restart      bool
		readOldUntil int
		replacement  int64
		want         error
	}{
		{name: "confirmed server conflict", opening: conflict, restart: true},
		{name: "newer authorized snapshot", restart: true},
		{name: "newer snapshot before owner readback", readOldUntil: 1, restart: true},
		{name: "newer snapshot before owner readback followed by another revision", readOldUntil: 1, restart: true, replacement: 3, want: errTargetChanged},
		{name: "newer snapshot after owner readback", readOldUntil: 2, restart: true},
		{name: "newer snapshot followed by another revision", readOldUntil: 2, restart: true, replacement: 3, want: errTargetChanged},
		{name: "abort from owner", ownerError: conflict, want: conflict},
		{name: "foreign domain", opening: wrongDomain.Err(), want: wrongDomain.Err()},
		{name: "other action", opening: wrongAction, want: wrongAction},
		{name: "retryable abort", opening: retryable, want: retryable},
		{name: "missing target", opening: conflict, restart: true, want: errTargetChanged,
			changeList: func(*ioriv1.ControllerTargetSummary) *ioriv1.ControllerTargetSummary { return nil }},
		{name: "old revision", opening: conflict, restart: true, want: errTargetChanged,
			changeList: func(row *ioriv1.ControllerTargetSummary) *ioriv1.ControllerTargetSummary {
				row.Revision = proto.Int64(1)
				return row
			}},
		{name: "different generation", opening: conflict, restart: true, want: errTargetChanged,
			changeList: func(row *ioriv1.ControllerTargetSummary) *ioriv1.ControllerTargetSummary {
				row.Generation++
				return row
			}},
		{name: "different address", opening: conflict, restart: true, want: errTargetChanged,
			changeList: func(row *ioriv1.ControllerTargetSummary) *ioriv1.ControllerTargetSummary {
				row.Address.AccountId = "elsewhere"
				return row
			}},
		{name: "revoked grant", opening: conflict, nextGet: revoked, restart: true, want: revoked},
		{name: "revoked identity", opening: conflict, restart: true, want: errInstallationEnrollment,
			changeTarget: func(target *ioriv1.ControllerTarget) { target.LiveWorkloadIdentity = nil }},
		{name: "different native UID", opening: conflict, restart: true, ownerUID: "replacement", want: errOwnerResponse},
		{name: "second conflict", opening: conflict, nextGet: conflict, restart: true, want: conflict},
		{name: "deadline while restarting", opening: conflict, restart: true, deadline: true, want: context.DeadlineExceeded},
		{name: "unknown dependency failure", opening: apierror.Dependency(), want: apierror.Dependency()},
		{name: "rate limit", opening: apierror.RateLimited(time.Second), want: apierror.RateLimited(time.Second)},
		{name: "unclassified abort", opening: status.Error(codes.Aborted, "unclassified abort"),
			want: status.Error(codes.Aborted, "unclassified abort")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			f.open()
			f.poll(nil)
			f.open()
			if tc.ownerUID != "" {
				f.ownerUID = tc.ownerUID
			}
			if tc.ownerError != nil {
				f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
					prepared.Owner.Transport = installationOwnerTestTransport(func(context.Context, []byte) ([]byte, int, error) {
						return nil, 0, tc.ownerError
					})
				}
			}
			synctest.Test(t, func(t *testing.T) {
				now := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				newTarget := proto.CloneOf(f.live)
				newTarget.Target.Revision, newTarget.Current.Revision = proto.Int64(2), 2
				newTarget.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
					ClusterId: f.identity.ClusterID, ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001",
					Audience: "urn:iori:vault:workload", ExpiresAt: timestamppb.New(now.Add(time.Minute)),
				}
				if tc.changeTarget != nil {
					tc.changeTarget(newTarget)
				}
				olderTarget := proto.CloneOf(f.live)
				olderTarget.LiveWorkloadIdentity = proto.CloneOf(newTarget.LiveWorkloadIdentity)
				var projectTokens, targetTokens []string
				var walks, initialReads int
				f.reader.listProjects = func(_ context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
					token := request.GetPageToken()
					projectTokens = append(projectTokens, token)
					switch token {
					case "":
						walks++
						return &ioriv1.ListAssignedProjectsResponse{NextPageToken: proto.String("project-page")}, nil
					case "project-page":
						return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{f.enrollment.Address.ProjectID}}, nil
					default:
						return nil, errAssignedProjects
					}
				}
				f.reader.list = func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
					token := request.GetPageToken()
					targetTokens = append(targetTokens, token)
					if token == "" {
						return &ioriv1.ListTargetsResponse{NextPageToken: proto.String("target-page")}, nil
					}
					row := proto.CloneOf(f.live.GetTarget())
					if walks > 1 {
						row = proto.CloneOf(newTarget.GetTarget())
						if tc.replacement != 0 {
							row.Revision = proto.Int64(tc.replacement)
						}
						if tc.changeList != nil {
							row = tc.changeList(row)
						}
					}
					if row == nil {
						return &ioriv1.ListTargetsResponse{}, nil
					}
					return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{row}}, nil
				}
				f.reader.get = func(readCtx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
					if walks == 1 {
						initialReads++
						if tc.opening != nil {
							if tc.deadline {
								time.Sleep(installationDiscoveryRefresh / 2)
							}
							return nil, tc.opening
						}
						if initialReads <= tc.readOldUntil {
							return proto.CloneOf(olderTarget), nil
						}
					}
					if walks > 1 && tc.deadline {
						<-readCtx.Done()
						return nil, readCtx.Err()
					}
					if walks > 1 && tc.nextGet != nil {
						return nil, tc.nextGet
					}
					return proto.CloneOf(newTarget), nil
				}
				output, done := make(chan installationListing), make(chan struct{})
				go func() {
					defer close(done)
					f.controller.listNativeInstallation(ctx, pollTestInterval, output)
				}()
				initial := <-output
				result := <-output
				restarted := result.restarting
				if restarted {
					result = <-output
				}
				cancel()
				<-done
				if initial.err != nil || initial.validation || len(initial.targets) != 1 || initial.targets[0].version().Revision != 1 {
					t.Fatalf("fixture did not list revision 1: %+v", initial)
				}
				wantProjectTokens, wantTargetTokens := []string{"", "project-page"}, []string{"", "target-page"}
				if tc.restart {
					wantProjectTokens = append(wantProjectTokens, wantProjectTokens...)
					wantTargetTokens = append(wantTargetTokens, wantTargetTokens...)
				}
				if !slices.Equal(projectTokens, wantProjectTokens) || !slices.Equal(targetTokens, wantTargetTokens) ||
					!result.validation || restarted != tc.restart || result.replaced != tc.restart {
					t.Fatalf("project cursors %v, target cursors %v, result %+v", projectTokens, targetTokens, result)
				}
				if tc.want == nil {
					if result.err != nil || len(result.targets) != 1 || result.targets[0].version().Revision != 2 {
						t.Fatalf("fresh, complete revision 2 did not validate: %+v", result)
					}
				} else {
					if result.err == nil || len(result.targets) != 0 ||
						(!errors.Is(result.err, tc.want) && status.Convert(result.err).String() != status.Convert(tc.want).String()) {
						t.Fatalf("validation returned %+v, want %v", result, tc.want)
					}
				}
				if tc.deadline && time.Since(now) != installationDiscoveryRefresh {
					t.Fatal("restart did not share the original refresh window")
				}
				if len(f.reports) != 1 || f.posts.Load() != 1 || f.provisions != 1 || f.activeEffects != 0 {
					t.Fatal("readiness discovery repeated an effect")
				}
			})
		})
	}
}
