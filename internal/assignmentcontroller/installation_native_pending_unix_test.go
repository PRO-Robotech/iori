//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativePendingDiscoveryRequiresStableSuccessor(t *testing.T) {
	denied := status.Error(codes.PermissionDenied, "access revoked")
	conflict := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "environment assignment base changed", "reread_target", false)
	for _, tc := range []struct {
		name                         string
		publication, closing, replay bool
		mutate                       func(*ioriv1.ControllerTarget)
		atRead                       int
		readErr                      error
		ownerUID                     string
		missingReceipt               bool
		replaceReceipt               bool
		want                         error
	}{
		{name: "first revision after list", publication: true, replay: true},
		{name: "first revision at closing read", publication: true, closing: true, replay: true},
		{name: "activation after list", replay: true},
		{name: "activation at closing read", closing: true, replay: true},
		{name: "second transition in same walk", publication: true, replay: true, atRead: 2,
			mutate: func(row *ioriv1.ControllerTarget) { row.Target.Mode = activeMode }, want: errTargetChanged},
		{name: "changed policy at publication", publication: true, closing: true, atRead: 2,
			mutate: func(row *ioriv1.ControllerTarget) { row.TrustedBuildState.Generation++ }, want: errTargetChanged},
		{name: "changed policy at activation", closing: true, atRead: 2,
			mutate: func(row *ioriv1.ControllerTarget) { row.TrustedBuildState.Generation++ }, want: errTargetChanged},
		{name: "changed revision at activation", closing: true, atRead: 2,
			mutate: func(row *ioriv1.ControllerTarget) { row.Target.Revision = proto.Int64(2); row.Current.Revision = 2 }, want: errTargetChanged},
		{name: "changed generation", atRead: 1, mutate: func(row *ioriv1.ControllerTarget) {
			row.Target.Generation++
			row.TrustedBuildState.AssignmentGeneration++
		}, want: errTargetChanged},
		{name: "initial revision skipped", publication: true, atRead: 1,
			mutate: func(row *ioriv1.ControllerTarget) { row.Target.Revision = proto.Int64(2); row.Current.Revision = 2 }, want: errTargetChanged},
		{name: "invalid spec", publication: true, atRead: 1, mutate: func(row *ioriv1.ControllerTarget) {
			row.Current.SpecDigest = "invalid"
		}, want: errTargetChanged},
		{name: "retirement", atRead: 1, mutate: func(row *ioriv1.ControllerTarget) { row.MoreWorkloadRetirements = true }, want: errTargetChanged},
		{name: "missing live identity", atRead: 1, mutate: func(row *ioriv1.ControllerTarget) { row.LiveWorkloadIdentity = nil }, want: errTargetChanged},
		{name: "expired identity", atRead: 1, mutate: func(row *ioriv1.ControllerTarget) {
			row.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}, want: errTargetChanged},
		{name: "wrong pending identity", publication: true, atRead: 1, mutate: func(row *ioriv1.ControllerTarget) {
			row.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{}
		}, want: errTargetChanged},
		{name: "wrong cluster", atRead: 1, mutate: func(row *ioriv1.ControllerTarget) { row.LiveWorkloadIdentity.ClusterId = "other" }, want: errTargetChanged},
		{name: "missing activation receipt", missingReceipt: true, want: workloadfence.ErrUnavailable},
		{name: "first publication before receipt", publication: true, missingReceipt: true, replay: true},
		{name: "changed receipt and owner", replaceReceipt: true, replay: true, want: errRecoveryRequired},
		{name: "changed owner", ownerUID: "different", replay: true, want: errOwnerResponse},
		{name: "access revoked during restart", atRead: 2, readErr: denied, replay: true, want: denied},
		{name: "V20 on pending", atRead: 1, readErr: conflict, want: conflict},
		{name: "V20 on closing pending read", closing: true, atRead: 2, readErr: conflict, want: conflict},
		{name: "opaque dependency", atRead: 1, readErr: apierror.Dependency(), want: apierror.Dependency()},
		{name: "changed pending anchor on fresh get", publication: true, replay: true, atRead: 2,
			mutate: func(row *ioriv1.ControllerTarget) { row.TrustedBuildState.Generation++ }, want: errTargetChanged},
		{name: "changed pending anchor on final get", publication: true, replay: true, atRead: 3,
			mutate: func(row *ioriv1.ControllerTarget) { row.TrustedBuildState.Generation++ }, want: errTargetChanged},
		{name: "another identity at final get", replay: true, atRead: 4,
			mutate: func(row *ioriv1.ControllerTarget) { row.LiveWorkloadIdentity.ClientId = "soc00000000000000002" }, want: errTargetChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			f.open()
			f.poll(nil)
			f.open()
			if tc.missingReceipt {
				f.controller.journal.directory = t.TempDir()
			}
			if tc.ownerUID != "" {
				f.ownerUID = tc.ownerUID
			}
			initial := proto.CloneOf(f.live)
			initial.Target.Mode = pendingMode
			initial.LiveWorkloadIdentity = nil
			after := proto.CloneOf(initial)
			if tc.publication {
				initial.Target.Revision = nil
				initial.Current = nil
			} else {
				after.Target.Mode = activeMode
				after.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
					ClusterId: f.identity.ClusterID, ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001",
					Audience: "urn:iori:vault:workload", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
				}
			}
			nativeBuilds := f.builds.Load()
			var projects, lists, reads int
			listProjects := f.reader.listProjects
			f.reader.listProjects = func(ctx context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
				projects++
				return listProjects(ctx, request)
			}
			f.reader.list = func(_ context.Context, _ *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				lists++
				row := initial
				if lists > 1 {
					row = after
				}
				return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{proto.CloneOf(row.Target)}}, nil
			}
			f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
				reads++
				row := proto.CloneOf(after)
				if tc.closing && reads == 1 {
					row = proto.CloneOf(initial)
				}
				if reads == tc.atRead {
					if tc.readErr != nil {
						return nil, tc.readErr
					}
					tc.mutate(row)
				}
				return row, nil
			}
			got := f.controller.collectNativeListing(t.Context(), pollTestInterval, false)
			if got.err != nil || len(got.targets) != 1 {
				t.Fatalf("initial listing: %+v", got)
			}
			result := f.controller.validateNativeListing(t.Context(), got.targets, nil)
			if (result.advance != nil) != tc.replay || result.err == nil {
				t.Fatalf("unexpected first validation: %+v", result)
			}
			if tc.replay {
				if f.builds.Load() != nativeBuilds {
					t.Fatal("owner bound before fresh walk")
				}
				if tc.replaceReceipt {
					path := initialSlotReceiptPath(f.directory, f.enrollment.Owners[0].Scope)
					raw, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					var receipt InitialSlotReceipt
					if err := json.Unmarshal(raw, &receipt); err != nil {
						t.Fatal(err)
					}
					f.ownerUID = "replacement"
					receipt.Native.Object.UID = f.ownerUID
					raw, err = json.Marshal(receipt)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				result = f.controller.restartNativeListing(t.Context(), pollTestInterval, time.Now().Add(installationDiscoveryRefresh), got.targets, result.advance)
				if !result.replaced || result.advance != nil || projects != 2 || lists != 2 {
					t.Fatalf("expected exactly one complete retry: %d/%d, %+v", projects, lists, result)
				}
			}
			if tc.want == nil {
				if result.err != nil || len(result.targets) != 1 || !proto.Equal(result.targets[0].summary, after.Target) {
					t.Fatalf("did not confirm new target: %+v", result)
				}
			} else if result.err == nil || len(result.targets) != 0 || (!errors.Is(result.err, tc.want) && status.Convert(result.err).String() != status.Convert(tc.want).String()) {
				t.Fatalf("got %+v, want %v", result, tc.want)
			}
			if tc.atRead > reads || ((tc.publication || tc.replaceReceipt) && f.builds.Load() != nativeBuilds) || len(f.reports) != 1 || f.posts.Load() != 1 || f.provisions != 1 || f.activeEffects != 0 {
				t.Fatalf("missed target read or repeated effect: reads=%d builds=%d reports=%d provisions=%d", reads, f.builds.Load(), len(f.reports), f.provisions)
			}
		})
	}
}

func TestPendingProgressNeverAuthorizesWorker(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	f.open()
	before := proto.CloneOf(f.live.Target)
	before.Mode = pendingMode
	active := proto.CloneOf(f.live)
	active.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
		ClusterId: f.identity.ClusterID, ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001",
		Audience: "urn:iori:vault:workload", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
	}
	f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return proto.CloneOf(active), nil }
	builds := f.builds.Load()
	candidate := targetCandidate{summary: before, foreign: true}
	_, ready, err := f.controller.enrollCandidate(t.Context(), candidate)
	if ready || err != errTargetChanged || nativeDiscoveryAdvanceFor(candidate, err) != nil || f.builds.Load() != builds || f.provisions != 1 {
		t.Fatalf("stale listing authorized work: %v, %v", ready, err)
	}
}

func TestNativeDiscoveryExpiryWhileCheckingLaterTarget(t *testing.T) {
	for _, v20 := range []bool{false, true} {
		name := "activation"
		if v20 {
			name = "revision conflict"
		}
		t.Run(name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			f.open()
			f.poll(nil)
			f.open()
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				expiry := start.Add(3 * time.Second)
				live := proto.CloneOf(f.live)
				live.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
					ClusterId: f.identity.ClusterID, ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001",
					Audience: "urn:iori:vault:workload", ExpiresAt: timestamppb.New(expiry),
				}
				old := proto.CloneOf(live.Target)
				if v20 {
					live.Target.Revision = proto.Int64(2)
					live.Current.Revision = 2
				} else {
					old.Mode = pendingMode
				}
				other := proto.CloneOf(live)
				other.Target.Mode = pendingMode
				other.Target.Address.EnvironmentId = "ien-99999999999999999"
				other.Target.Revision = nil
				other.Current = nil
				other.LiveWorkloadIdentity = nil
				var walks, slowReads int
				f.reader.list = func(context.Context, *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
					walks++
					first := live.Target
					if walks == 1 {
						first = old
					}
					return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{first, other.Target}}, nil
				}
				f.reader.get = func(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
					if walks == 1 && v20 {
						return nil, apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "base changed", "reread_target", false)
					}
					if id == other.Target.Address.EnvironmentId {
						slowReads++
						if slowReads == 1 {
							time.Sleep(4 * time.Second)
						}
						if ctx.Err() != nil {
							return nil, ctx.Err()
						}
						return proto.CloneOf(other), nil
					}
					return proto.CloneOf(live), nil
				}
				ctx := t.Context()
				listed := f.controller.collectNativeListing(ctx, pollTestInterval, false)
				check := f.controller.validateNativeListing(ctx, listed.targets, nil)
				if check.advance == nil || len(listed.targets) != 2 {
					t.Fatalf("missing progress: %+v, %+v", listed, check)
				}
				result := f.controller.restartNativeListing(ctx, pollTestInterval, start.Add(installationDiscoveryRefresh), listed.targets, check.advance)
				if !errors.Is(result.err, context.DeadlineExceeded) || !result.deadline.Equal(expiry) || len(result.targets) != 0 || walks != 2 || slowReads == 0 {
					t.Fatalf("accepted stale identity: %+v walks=%d slow=%d", result, walks, slowReads)
				}
			})
		})
	}
}
