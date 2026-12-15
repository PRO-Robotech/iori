// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestD6InitialWorkloadAssignment(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database, runtime = "iori_initial_placement_test", "iori_initial_placement_api"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_initial_placement_api LOGIN IN ROLE iori_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'placement',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "fixture-owner-a"}})
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	_, planner, err := effectreadback.NewLocalPlacement(ctx, effectreadback.LocalPlacementConfig{
		InstallationID: fenceAudience, Catalogue: targets,
		InitialWorkload: &effectreadback.InitialWorkloadPlacement{
			AccountID: fixtureAccount, ControllerID: controllerA, TargetID: targets[0].TargetID,
			ControllerAvailable: func(context.Context) (bool, error) { return true, nil },
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var permissionCalls atomic.Int32
	var mode atomic.Int32
	authorities := &assignmentAuthorities{testAuthorities: new(testAuthorities), planner: planner}
	authorities.controllerPermission = func(_ context.Context, actor access.Actor, controller, project, environment string) (bool, error) {
		permissionCalls.Add(1)
		if actor.SubjectID != "user:dl01" || actor.ClientID != "dl01" || controller != controllerA ||
			project != fixtureProject || environment != fixtureEnvironment {
			t.Error("controller eligibility check did not preserve exact original actor and target scope")
			return false, access.ErrUnavailable
		}
		switch mode.Load() {
		case 1:
			return false, access.ErrUnavailable
		case 2:
			authorities.denyAssign.Store(true)
			return true, nil
		default:
			return mode.Load() == 3, nil
		}
	}
	repo, err := store.New(testPoolInDB(t, socket, runtime, database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	svc := assignmentService(t, repo, authorities, newBarrierFixture(t), service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	public := serveAssignmentHTTPS(t, svc, authorities)
	private, other := serveAssignmentControllers(t, svc, authorities)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	otherController := ioriv1.NewInternalControllerServiceClient(other)
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject,
		ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}
	selector := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	const key = "initial-workload-assignment-key"
	assign := func(id string) httpResult {
		body := fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"0"}`, id)
		return callHTTP(ctx, public.Client(), public.URL, http.MethodPost, assignPath, body, key, fixtureToken)
	}
	assertCounts := func(want int) {
		t.Helper()
		var generations, receipts, audits int
		err := admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM iori.assignment_generations WHERE environment_id = $1),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id = $1),
			(SELECT count(*) FROM iori.audit_events WHERE environment_id = $1)`, fixtureEnvironment).Scan(&generations, &receipts, &audits)
		if err != nil || generations != want || receipts != want || audits != want {
			t.Fatalf("counts generation=%d receipt=%d audit=%d, wanted %d of each: %v", generations, receipts, audits, want, err)
		}
	}
	privateActor := barrierActor(ctx, controllerA, "initial-workload-discovery")
	requireProjects := func(want ...string) {
		t.Helper()
		page, err := controller.ListAssignedProjects(privateActor, &ioriv1.ListAssignedProjectsRequest{})
		if err != nil || !slices.Equal(page.GetProjectIds(), want) || page.GetNextPageToken() != "" {
			t.Fatalf("assigned Projects = %v, %v, want %v", page, err, want)
		}
	}
	requireTargets := func(want int) {
		t.Helper()
		page, err := controller.ListTargets(privateActor, &ioriv1.ListTargetsRequest{ProjectId: fixtureProject})
		if err != nil || len(page.GetTargets()) != want || page.GetNextPageToken() != "" {
			t.Fatalf("targets for the first Project = %v, %v, want %d targets", page, err, want)
		}
		if want != 0 {
			target := page.GetTargets()[0]
			if target.GetAddress().GetEnvironmentId() != fixtureEnvironment || target.GetGeneration() != 1 ||
				target.GetRevision() != 0 || target.GetMode() != "pending_barrier" {
				t.Fatalf("listed first assignment = %v", target)
			}
		}
	}

	view := new(ioriv1.AssignmentView)
	callHTTP(ctx, public.Client(), public.URL, http.MethodGet, assignView, "", "", fixtureToken).decode(t, view)
	if view.GetState() != "not_requested" {
		t.Fatalf("empty assignment view = %v", view)
	}
	if _, err := controller.GetTarget(barrierActor(ctx, controllerA, "initial-workload-before"), selector); status.Code(err) != codes.NotFound {
		t.Fatalf("unassigned controller GetTarget = %v", err)
	}
	requireProjects()
	requireTargets(0)
	plan, err := planner.PlanAssignment(ctx, service.AssignmentPlanQuery{Address: address, ControllerSubjectID: controllerA, Generation: 1})
	if err != nil || !plan.InitialWorkloadPlacement || len(plan.Targets) != 1 {
		t.Fatalf("dry plan = %+v, %v", plan, err)
	}
	assertCounts(0)

	authorities.unconfirmed.Store(true)
	assign(controllerA).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	authorities.unconfirmed.Store(false)
	assign(controllerB).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	if permissionCalls.Load() != 0 {
		t.Fatal("an invalid registration or uninstalled subject reached the controller grant check")
	}
	assign(controllerA).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	mode.Store(1)
	assign(controllerA).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	mode.Store(2)
	assign(controllerA).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authorities.denyAssign.Store(false)
	assertCounts(0)

	mode.Store(3)
	saved := new(operation.Operation)
	assign(controllerA).decode(t, saved)
	receipt := new(ioriv1.AssignmentReceipt)
	if saved.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetGeneration() != 1 {
		t.Fatalf("initial assignment receipt = %v", saved)
	}
	state, err := repo.ReadAssignment(ctx, address)
	if err != nil || state.Latest == nil || !state.Latest.InitialWorkloadPlacement || state.Latest.TargetsDigest != digest ||
		state.Current != nil || state.Active != nil || state.Latest.Generation != 1 {
		t.Fatalf("committed initial workload placement = %+v, %v", state, err)
	}
	result, err := controller.GetTarget(barrierActor(ctx, controllerA, "initial-workload-after"), selector)
	if err != nil || result.GetPlanState() != "usable" || result.GetTarget().GetGeneration() != 1 ||
		result.GetTarget().GetRevision() != 0 || result.GetTarget().GetMode() != "pending_barrier" ||
		result.GetProtectedTargetsDigest() != digest || len(result.GetProtectedTargets()) != 1 {
		t.Fatalf("controller's initial target = %v, %v", result, err)
	}
	if _, err := otherController.GetTarget(barrierActor(ctx, controllerB, "initial-workload-other"), selector); status.Code(err) != codes.NotFound {
		t.Fatalf("neighbor controller GetTarget = %v", err)
	}
	requireProjects(fixtureProject)
	requireTargets(1)
	authorities.denyTarget.Store(true)
	requireProjects(fixtureProject)
	requireTargets(0)
	if _, err := controller.GetTarget(privateActor, selector); status.Code(err) != codes.NotFound {
		t.Fatalf("GetTarget after Environment grant withdrawal = %v", err)
	}
	authorities.denyTarget.Store(false)
	authorities.denyProject.Store(true)
	requireProjects()
	if _, err := controller.GetTarget(privateActor, selector); status.Code(err) != codes.NotFound {
		t.Fatalf("GetTarget after Project grant withdrawal = %v", err)
	}
	authorities.denyProject.Store(false)
	requireProjects(fixtureProject)
	requireTargets(1)
	replay := new(operation.Operation)
	assign(controllerA).decode(t, replay)
	if !proto.Equal(saved, replay) || permissionCalls.Load() != 4 {
		t.Fatalf("replay changed the operation or re-ran initial placement: %v, eligibility reads = %d", replay, permissionCalls.Load())
	}
	assertCounts(1)
}
