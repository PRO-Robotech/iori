// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestVaultWorkloadTargetReadsCurrentAssignment(t *testing.T) {
	address := store.Address{AccountID: "acc00000000000000002", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	target, targetDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "workloads"}})
	if !ok {
		t.Fatal("invalid fixture target")
	}
	for _, tc := range []struct {
		name, component, wantedTarget string
		mode, plan                    string
		fresh, planOutdated           bool
		changeOnSecondRead, withdrawn bool
		want                          codes.Code
	}{
		{name: "active and registered", component: "app", wantedTarget: "workloads", mode: "active", plan: "usable", fresh: true},
		{name: "pending barrier", component: "app", wantedTarget: "workloads", mode: "pending_barrier", plan: "outdated", fresh: true},
		{name: "outdated plan", component: "app", wantedTarget: "workloads", mode: "active", plan: "outdated", fresh: true, planOutdated: true},
		{name: "removed component", component: "gone", wantedTarget: "workloads", mode: "active", plan: "outdated", fresh: true},
		{name: "withdrawn target", component: "app", wantedTarget: "gone", mode: "active", plan: "outdated", fresh: true},
		{name: "revoked registration", component: "app", wantedTarget: "workloads", mode: "active", withdrawn: true},
		{name: "revision changes while checking", component: "app", wantedTarget: "workloads", mode: "active", fresh: true,
			changeOnSecondRead: true, want: codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requested, activated := time.Now().Add(-2*time.Minute), time.Now().Add(-time.Minute)
			first := store.AssignmentState{
				Address: address,
				Latest: &store.AssignmentRecord{Generation: 12, ControllerSubjectID: "controller", RequestedAt: requested,
					Targets: target, TargetsDigest: targetDigest},
				Current: &store.Snapshot{Revision: 99, NormalizationVersion: 1, CreatedAt: requested,
					Digest: "sha256:" + strings.Repeat("a", 64), Spec: []byte(`{"components":[{"componentId":"app","kind":"worker"}]}`)},
			}
			if tc.mode == "active" {
				first.Latest.ActivatedAt = &activated
				first.Active = first.Latest
			}
			checks, reads, plans := 0, 0, 0
			svc := &Service{
				registration: projectionTargetRegistration(func(_ context.Context, got store.Address) (bool, error) {
					checks++
					if got != address {
						t.Fatalf("cross-scope registration check: %+v", got)
					}
					return tc.fresh || checks == 1, nil
				}),
				assignments: &assignments{
					repo: projectionTargetRepository{read: func(_ context.Context, got store.Address) (store.AssignmentState, error) {
						reads++
						if got != address {
							t.Fatalf("cross-scope assignment read: %+v", got)
						}
						view := first
						if tc.changeOnSecondRead && reads == 2 {
							snapshot := *view.Current
							snapshot.Revision++
							view.Current = &snapshot
						}
						return view, nil
					}},
					plans: projectionTargetPlanner(func(_ context.Context, query AssignmentPlanQuery) (AssignmentPlan, error) {
						plans++
						if query.Address != address || query.PinnedTargetsDigest != targetDigest || query.Revision != 99 ||
							query.Generation != 12 || query.ControllerSubjectID != "controller" {
							t.Fatalf("plan read lost assignment coordinates: %+v", query)
						}
						return AssignmentPlan{Address: address, ControllerSubjectID: query.ControllerSubjectID, Generation: query.Generation,
							Revision: query.Revision, Targets: target, Outdated: tc.planOutdated}, nil
					}),
				},
			}
			reply, err := svc.ReadVaultWorkloadTarget(t.Context(), address, tc.component, tc.wantedTarget)
			wantedChecks := 2
			if tc.changeOnSecondRead {
				wantedChecks = 1
			}
			if status.Code(err) != tc.want || checks != wantedChecks {
				t.Fatalf("read returned %v after %d registration checks", err, checks)
			}
			if tc.want != codes.OK || tc.withdrawn {
				if reply != nil {
					t.Fatal("failed or withdrawn read disclosed a declaration")
				}
				return
			}
			if (tc.mode != "active" || tc.wantedTarget == "gone") && plans != 0 {
				t.Fatal("definitively unavailable target queried the placement planner")
			}
			if reads != 2 || reply.GetTarget().GetMode() != tc.mode || reply.GetTarget().GetGeneration() != 12 ||
				reply.GetTarget().GetRevision() != 99 || reply.GetPlanState() != tc.plan || reply.GetProtectedTargetsDigest() != targetDigest {
				t.Fatalf("wrong target after %d reads: %v", reads, reply)
			}
			if (reply.GetCurrent() != nil) != (tc.mode == "active" && tc.plan == "usable") {
				t.Fatalf("declaration visibility did not match the active assignment: %v", reply)
			}
		})
	}
}

type projectionTargetRegistration func(context.Context, store.Address) (bool, error)

func (f projectionTargetRegistration) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	return f(ctx, address)
}

type projectionTargetRepository struct {
	AssignmentRepository
	read func(context.Context, store.Address) (store.AssignmentState, error)
}

func (f projectionTargetRepository) ReadAssignment(ctx context.Context, address store.Address) (store.AssignmentState, error) {
	return f.read(ctx, address)
}

type projectionTargetPlanner func(context.Context, AssignmentPlanQuery) (AssignmentPlan, error)

func (f projectionTargetPlanner) PlanAssignment(ctx context.Context, query AssignmentPlanQuery) (AssignmentPlan, error) {
	return f(ctx, query)
}
