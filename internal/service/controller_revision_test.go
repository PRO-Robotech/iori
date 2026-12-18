// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"slices"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func advanceControllerRevision(state *store.AssignmentState) {
	next := *state.Current
	next.Revision++
	next.Digest = testScopedObservationDigest("b")
	state.Current = &next
}

func TestGetTargetDetectsConcurrentActiveRevisionAdvance(t *testing.T) {
	f, controller, expected, ctx := scopedControllerFixture(t)
	f.changeClosingState = advanceControllerRevision
	req := &ioriv1.GetTargetRequest{EnvironmentId: expected.Address.EnvironmentID}
	target, err := controller.GetTarget(ctx, req)
	st := status.Convert(err)
	if target != nil || st.Code() != codes.Aborted || len(st.Details()) != 1 {
		t.Fatalf("expected a typed conflict without any target data, got %v, %v", target, err)
	}
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	if !ok || info.Domain != apierror.Domain || info.Reason != "ASSIGNMENT_CONFLICT" || len(info.Metadata) != 2 ||
		info.Metadata["nextAction"] != "reread_target" || info.Metadata["retryable"] != "false" {
		t.Fatalf("unexpected conflict details: %v", info)
	}
	calls := []string{"check", "environment", "assignment", "project", "registration", "check", "quota", "placement", "registration", "check", "project", "assignment"}
	if !slices.Equal(f.calls, calls) {
		t.Fatalf("changed closing checks or quota: %v", f.calls)
	}
	f.calls = nil
	f.changeClosingState = nil
	advanceControllerRevision(&f.state)
	target, err = controller.GetTarget(ctx, req)
	if err != nil || target.GetTarget().GetRevision() != expected.SpecRevision+1 || target.GetPlanState() != "usable" || !slices.Equal(f.calls, calls) {
		t.Fatalf("new read did not check the entire new revision: %v, %v, %v", target, err, f.calls)
	}
}

func TestControllerRevisionAdvanceRequiresUnchangedActivePlacement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*scopedControllerTestFixture)
		change func(*store.AssignmentState)
		want   codes.Code
	}{
		{"rollback of revision number", nil, func(s *store.AssignmentState) { s.Current.Revision -= 2 }, codes.Unavailable},
		{"missing snapshot", nil, func(s *store.AssignmentState) { s.Current = nil }, codes.Unavailable},
		{"changed trust", nil, func(s *store.AssignmentState) { s.TrustedBuild.Generation++ }, codes.Unavailable},
		{"changed generation", nil, func(s *store.AssignmentState) { r := *s.Latest; r.Generation++; s.Latest, s.Active = &r, &r }, codes.Unavailable},
		{"changed inventory", nil, func(s *store.AssignmentState) {
			r := *s.Latest
			r.TargetsDigest = testScopedObservationDigest("b")
			s.Latest, s.Active = &r, &r
		}, codes.Unavailable},
		{"new route retirement", nil, func(s *store.AssignmentState) {
			s.RouteRetirements = []store.RouteRetirement{{RemovedAtRevision: s.Current.Revision}}
		}, codes.Unavailable},
		{"new workload retirement", nil, func(s *store.AssignmentState) {
			s.WorkloadRetirements = []store.WorkloadRetirement{{RemovedAtRevision: s.Current.Revision}}
		}, codes.Unavailable},
		{"changed retirement tail", nil, func(s *store.AssignmentState) { s.MoreWorkloadRetirements = true }, codes.Unavailable},
		{"pending", func(f *scopedControllerTestFixture) { f.state.Latest.ActivatedAt = nil; f.state.Active = nil }, nil, codes.Unavailable},
		{"outdated", func(f *scopedControllerTestFixture) { f.outdated = true }, nil, codes.Unavailable},
		{"withdrawn", func(f *scopedControllerTestFixture) { f.withdrawAfterPlan = true }, nil, codes.NotFound},
		{"denied", func(f *scopedControllerTestFixture) { f.denyAfterPlan = true }, nil, codes.NotFound},
		{"WAL unavailable", func(f *scopedControllerTestFixture) {
			f.onPlan = func() { f.assignmentErr = store.ErrWALAuthorityUnavailable }
		}, nil, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, controller, expected, ctx := scopedControllerFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			f.changeClosingState = func(s *store.AssignmentState) {
				advanceControllerRevision(s)
				if tc.change != nil {
					tc.change(s)
				}
			}
			target, err := controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: expected.Address.EnvironmentID})
			if target != nil || status.Code(err) != tc.want {
				t.Fatalf("changed authority or placement classified as a revision read: %v, %v", target, err)
			}
		})
	}
}

func TestScopedObservationNeverFollowsANewerRevision(t *testing.T) {
	f, controller, expected, ctx := scopedControllerFixture(t)
	f.changeClosingState = advanceControllerRevision
	err := controller.ConfirmScopedWorkloadObservation(ctx, expected)
	if status.Code(err) != codes.Unavailable || len(f.assignmentReads) != 2 || slices.Contains(f.calls, "quota") {
		t.Fatalf("exact observation changed behavior: %v, %v", err, f.calls)
	}
}
