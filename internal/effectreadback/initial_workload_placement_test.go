// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestLocalInitialWorkloadPlacement(t *testing.T) {
	_, fixtureRead := fixedOwnerInputs(t)
	targets, digest, ok := store.CanonicalFenceTargets(fixtureRead.ProtectedTargets[:1])
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	address := fixtureRead.Scope.Address
	var enrolled = true
	config := LocalPlacementConfig{
		InstallationID: placementTestInstallation, Catalogue: fixtureRead.ProtectedTargets,
		InitialWorkload: &InitialWorkloadPlacement{
			AccountID: address.AccountID, ControllerID: fixedOwnerController, TargetID: targets[0].TargetID,
			ControllerAvailable: func(context.Context) (bool, error) { return enrolled, nil },
		},
	}
	ctx := t.Context()
	resolver, planner, err := NewLocalPlacement(ctx, config, nil)
	if err != nil {
		t.Fatal(err)
	}
	query := service.AssignmentPlanQuery{Address: address, ControllerSubjectID: fixedOwnerController, Generation: 1}
	plan, err := planner.PlanAssignment(ctx, query)
	if err != nil || !plan.InitialWorkloadPlacement || plan.Outdated || !slices.Equal(plan.Targets, targets) {
		t.Fatalf("initial plan = %+v, %v", plan, err)
	}
	newProject := query
	newProject.Address.ProjectID = "new-project"
	if plan, err := planner.PlanAssignment(ctx, newProject); err != nil || plan.Address != newProject.Address ||
		!plan.InitialWorkloadPlacement || !slices.Equal(plan.Targets, targets) {
		t.Fatalf("first plan in a new project = %+v, %v", plan, err)
	}
	for name, change := range map[string]func(*service.AssignmentPlanQuery){
		"neighbor account":    func(q *service.AssignmentPlanQuery) { q.Address.AccountID = "neighbor" },
		"other controller":    func(q *service.AssignmentPlanQuery) { q.ControllerSubjectID = "neighbor" },
		"missing application": func(q *service.AssignmentPlanQuery) { q.Address.ApplicationID = "" },
		"nonzero revision":    func(q *service.AssignmentPlanQuery) { q.Revision = 1 },
		"next generation":     func(q *service.AssignmentPlanQuery) { q.Generation = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			probe := query
			change(&probe)
			if plan, err := planner.PlanAssignment(ctx, probe); err == nil {
				t.Fatalf("unexpected plan: %+v", plan)
			}
		})
	}
	enrolled = false
	if plan, err := planner.PlanAssignment(ctx, query); err == nil {
		t.Fatalf("controller removed from enrollment still eligible: %+v", plan)
	}
	enrolled = true

	query.Latest = &store.AssignmentRecord{Generation: 1, ControllerSubjectID: fixedOwnerController, Targets: targets, TargetsDigest: digest}
	query.PinnedTargetsDigest = digest
	if plan, err := planner.PlanAssignment(ctx, query); err == nil {
		t.Fatalf("unmarked legacy assignment entered the logical path: %+v", plan)
	}
	query.Latest.InitialWorkloadPlacement = true
	if plan, err := planner.PlanAssignment(ctx, query); err != nil || plan.Outdated || !slices.Equal(plan.Targets, targets) {
		t.Fatalf("pinned initial plan = %+v, %v", plan, err)
	}

	read := fixtureRead
	read.Scope.ProtectedTargetsDigest = digest
	read.ProtectedTargets = targets
	if rows, err := resolver.ResolveReadTargets(ctx, read); err == nil || len(rows) != 0 {
		t.Fatalf("unmarked legacy assignment resolved via the logical path: %v, %v", rows, err)
	}
	read.InitialWorkloadPlacement = true
	if rows, err := resolver.ResolveReadTargets(ctx, read); err != nil ||
		!slices.Equal(rows, []TargetSelection{{ItemID: read.Items[0].ID, Target: targets[0]}}) {
		t.Fatalf("logical instances selection = %v, %v", rows, err)
	}
	read.Items = []statusevidence.ReadItem{{ID: "retired", Kind: statusevidence.KindRetiredWorkload}}
	if rows, err := resolver.ResolveReadTargets(ctx, read); err == nil || len(rows) != 0 {
		t.Fatalf("logical placement claimed retirement ownership: %v, %v", rows, err)
	}

	config.InitialWorkload.TargetID = fixtureRead.ProtectedTargets[1].TargetID
	_, changed, err := NewLocalPlacement(ctx, config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := changed.PlanAssignment(ctx, query); err != nil || !plan.Outdated {
		t.Fatalf("changed topology was accepted for the pinned assignment: %+v, %v", plan, err)
	}
	config.InitialWorkload.TargetID = "target-without-proof"
	if resolver, planner, err := NewLocalPlacement(ctx, config, nil); err == nil || resolver != nil || planner != nil {
		t.Fatal("initial workload placement started without a provable target")
	}
}

func TestLocalInitialWorkloadPlacementDefersToExact(t *testing.T) {
	profiles, read := fixedOwnerInputs(t)
	const initialController = "initial-controller"
	_, planner, err := NewLocalPlacement(t.Context(), LocalPlacementConfig{
		InstallationID: placementTestInstallation, ReaderURI: fixedOwnerReader,
		Profiles: profiles, Catalogue: read.ProtectedTargets,
		InitialWorkload: &InitialWorkloadPlacement{
			AccountID: read.Scope.Address.AccountID, ControllerID: initialController, TargetID: read.ProtectedTargets[0].TargetID,
			ControllerAvailable: func(context.Context) (bool, error) { return true, nil },
		},
	}, newTestPlacementSealer())
	if err != nil {
		t.Fatal(err)
	}
	query := service.AssignmentPlanQuery{Address: read.Scope.Address, ControllerSubjectID: fixedOwnerController, Generation: 1}
	if plan, err := planner.PlanAssignment(t.Context(), query); err != nil || plan.InitialWorkloadPlacement ||
		!slices.Equal(plan.Targets, read.ProtectedTargets) {
		t.Fatalf("exact placement changed by logical fallback: %+v, %v", plan, err)
	}
	query.ControllerSubjectID = initialController
	if plan, err := planner.PlanAssignment(t.Context(), query); err == nil {
		t.Fatalf("exact profile denial fell through to logical placement: %+v", plan)
	}
}
