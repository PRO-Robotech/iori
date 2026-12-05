// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAuthorityChecksFreshAssignmentAndApprovedRender(t *testing.T) {
	ctx := t.Context()
	const controller = "sa-controller"
	key := workloadfence.Key{InstallationID: "fixture", OwnerID: "owner", TargetID: "slot-owner",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	object := workloadfence.Object{Namespace: key.Address.AccountID, NamespaceUID: "ns-uid", ClusterID: "cluster", Name: "slot", UID: "uid"}
	inventory, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}, {Kind: "routes", TargetID: "edge"}})
	if !ok {
		t.Fatal("invalid inventory fixture")
	}
	pair := workloadfence.Pair{Generation: 4, Revision: 2, TargetsDigest: digest}
	exact := &ioriv1.ControllerTarget{ProtectedTargetsDigest: digest, PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Generation: 4, Mode: "active", Revision: proto.Int64(2),
			Address: &ioriv1.EnvironmentAddress{AccountId: key.Address.AccountID, ProjectId: key.Address.ProjectID,
				ApplicationId: key.Address.ApplicationID, EnvironmentId: key.Address.EnvironmentID}},
		Current: &ioriv1.SpecSnapshot{Revision: 2, SpecDigest: digest, Spec: &ioriv1.ApplicationSpec{}}}
	for _, target := range inventory {
		exact.ProtectedTargets = append(exact.ProtectedTargets, &ioriv1.FenceTarget{Kind: target.Kind, TargetId: target.TargetID})
	}
	source := &targetFixture{Controller: controller, Account: key.Address.AccountID, reply: exact}
	planCalls, renderCalls := 0, 0
	planFixture := func(query effectreadback.WorkloadPlanQuery) *effectreadback.WorkloadPlan {
		now := time.Now().UTC()
		return &effectreadback.WorkloadPlan{Scope: query.Scope, ComponentID: query.ComponentID, MeasuredAt: now, ReadAt: now,
			Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}, ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID}
	}
	changePlan := func(_ *effectreadback.WorkloadPlan) {}
	plans := fakePlanReader(func(_ context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
		planCalls++
		if query.Scope.Address != key.Address || query.Scope.ProtectedTargetsDigest != digest ||
			!slices.Equal(query.ProtectedTargets, inventory) {
			t.Fatal("plan requested outside the current exact assignment")
		}
		plan := planFixture(query)
		changePlan(plan)
		return plan, nil
	})
	renderer := fakeRenderer(func(_ context.Context, got workloadfence.Key, target *ioriv1.ControllerTarget,
		plan *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
		renderCalls++
		if got != key || !proto.Equal(target, exact) || plan.ComponentID != "web" {
			t.Fatal("renderer received unexpected inputs")
		}
		return workloadfence.WorkloadChange{Replicas: 2, Template: json.RawMessage(`{"spec":{}}`)}, nil
	})
	config := AuthorityConfig{Key: key, Object: object, ControllerID: controller, ComponentID: "web", Targets: source, Plans: plans, Renderer: renderer}
	authority, err := NewAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
		want error
	}{
		{"valid active target", func(*ioriv1.ControllerTarget) {}, nil},
		{"pending target", func(r *ioriv1.ControllerTarget) { r.Target.Mode = "pending_barrier" }, workloadfence.ErrDenied},
		{"superseded controller generation", func(r *ioriv1.ControllerTarget) { r.Target.Generation++ }, workloadfence.ErrStale},
		{"wrong tenant", func(r *ioriv1.ControllerTarget) { r.Target.Address.AccountId = "foreign" }, workloadfence.ErrUnavailable},
		{"outdated placement", func(r *ioriv1.ControllerTarget) { r.PlanState = "outdated" }, workloadfence.ErrStale},
		{"inventory response contradicts digest", func(r *ioriv1.ControllerTarget) { r.ProtectedTargets = r.ProtectedTargets[1:] }, workloadfence.ErrUnavailable},
		{"contradictory exact spec", func(r *ioriv1.ControllerTarget) { r.Current.Revision++ }, workloadfence.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(exact)
			tc.edit(source.reply)
			if err := authority.AuthorizeGate(ctx, workloadfence.OpenGate, key, pair, controller); !errors.Is(err, tc.want) {
				t.Fatalf("gate admission = %v, want %v", err, tc.want)
			}
			if tc.name == "pending target" {
				if err := authority.AuthorizeGate(ctx, workloadfence.PrepareGate, key, pair, controller); err != nil {
					t.Fatalf("pending target could not close its fence: %v", err)
				}
			}
		})
	}
	source.reply = exact
	source.err = status.Error(codes.PermissionDenied, "fixture controller token revoked")
	if err := authority.AuthorizeGate(ctx, workloadfence.OpenGate, key, pair, controller); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("revoked token returned %v", err)
	}
	source.err = nil
	request := workloadfence.WorkRequest{ID: "apply", ControllerIdentity: controller, ComponentID: "web", Pair: pair}
	for _, change := range []func(*effectreadback.WorkloadPlan){
		func(p *effectreadback.WorkloadPlan) { p.ClusterID = "other-cluster" },
		func(p *effectreadback.WorkloadPlan) { p.Scope.SpecRevision++ },
		func(p *effectreadback.WorkloadPlan) {
			p.MeasuredAt = p.ReadAt.Add(-10 * time.Second)
			p.ReadAt = p.MeasuredAt
		},
	} {
		changePlan = change
		if _, err := authority.LoadChange(ctx, key, request); !errors.Is(err, workloadfence.ErrUnavailable) || renderCalls != 0 {
			t.Fatalf("inexact workload plan reached rendering: %v, %d renders", err, renderCalls)
		}
	}
	changePlan = func(*effectreadback.WorkloadPlan) {}
	if change, err := authority.LoadChange(ctx, key, request); err != nil || change.Replicas != 2 || renderCalls != 1 || planCalls != 4 {
		t.Fatalf("render result %v, renders=%d plans=%d: %v", change, renderCalls, planCalls, err)
	}
	config.ControllerID = "unbound-controller"
	if _, err := NewAuthority(config); !errors.Is(err, workloadfence.ErrInvalid) {
		t.Fatalf("controller remapping without a transport identity: %v", err)
	}
}

type targetFixture struct {
	Controller, Account string
	reply               *ioriv1.ControllerTarget
	err                 error
}

func (f *targetFixture) BoundController() (string, string) { return f.Controller, f.Account }
func (f *targetFixture) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return f.reply, f.err
}

type fakePlanReader func(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)

func (f fakePlanReader) ReadWorkloadPlan(ctx context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	return f(ctx, query)
}

type fakeRenderer func(context.Context, workloadfence.Key, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error)

func (f fakeRenderer) Render(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget,
	plan *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
	return f(ctx, key, target, plan)
}
