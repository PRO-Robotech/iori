// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type installationPlanFunc func(context.Context, service.AssignmentPlanQuery) (service.AssignmentPlan, error)

func (f installationPlanFunc) PlanAssignment(ctx context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	return f(ctx, query)
}

func TestD6InstallationControllerProjects(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database, runtime = "iori_installation_controller_projects_test", "iori_installation_controller_runtime"
	home := "acc-00000000000000042"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_installation_controller_runtime LOGIN IN ROLE iori_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'placement',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true), ($1,$2,$3,$5,'other',true)`,
		fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, secondEnvironment)

	targets := []store.FenceTarget{{Kind: "workloads", TargetID: "fixture-owner-a"}}
	authorities := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	authorities.installationHomeAccount.Store(&home)
	authorities.installationProjects.Store(true)
	authorities.denyProject.Store(true)
	_, planner, err := effectreadback.NewLocalPlacement(ctx, effectreadback.LocalPlacementConfig{
		InstallationID: fenceAudience, Catalogue: targets,
		InitialWorkload: &effectreadback.InitialWorkloadPlacement{
			AccountID: home, ControllerID: controllerA, TargetID: targets[0].TargetID,
			InstallationProjects: true,
			ControllerAvailable:  func(context.Context) (bool, error) { return authorities.installationProjects.Load(), nil },
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorities.planner = installationPlanFunc(func(ctx context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
		if query.Address.EnvironmentID == secondEnvironment {
			return service.AssignmentPlan{Address: query.Address, ControllerSubjectID: query.ControllerSubjectID,
				Generation: query.Generation, Revision: query.Revision, Targets: targets}, nil
		}
		return planner.PlanAssignment(ctx, query)
	})
	authorities.controllerPermission = func(ctx context.Context, actor access.Actor, controller, project, environment string) (bool, error) {
		if actor.SubjectID != "user:dl01" || actor.AccountID != "" || actor.ClientID != "dl01" ||
			controller != controllerA || project != fixtureProject || environment != fixtureEnvironment {
			t.Errorf("controller eligibility has an unexpected requester or target: %+v %s %s %s", actor, controller, project, environment)
			return false, access.ErrUnavailable
		}
		machine := access.Actor{SubjectID: "service_account:" + controller, AccountID: home}
		if allowed, err := authorities.Check(ctx, machine, "project:"+project, "v_get"); err != nil || !allowed {
			return false, err
		}
		for _, relation := range []string{"v_readcontrollertarget", "v_reportassignmentbarrier", "v_reportstatus"} {
			if allowed, err := authorities.Check(ctx, machine, "iori_environment:"+environment, relation); err != nil || !allowed {
				return false, err
			}
		}
		return true, nil
	}

	repo, err := store.New(testPoolInDB(t, socket, runtime, database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	svc := assignmentService(t, repo, authorities, newBarrierFixture(t), service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	evidence := new(statusOwnerFixture)
	svc, err = svc.WithStatusReports(repo, evidence)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithRequestQuota(func(ctx context.Context, subject string, address store.Address, mutation bool) (time.Duration, error) {
		return repo.SpendRequestQuota(ctx, subject, address, mutation, strings.HasPrefix(subject, "service_account:"))
	})
	if err != nil {
		t.Fatal(err)
	}
	public := serveAssignmentHTTPS(t, svc, authorities)
	private, other := serveAssignmentControllers(t, svc, authorities)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	neighbor := ioriv1.NewInternalControllerServiceClient(other)
	machine := barrierActor(ctx, controllerA, "installation-controller-discovery")
	neighborMachine := barrierActor(ctx, controllerB, "installation-controller-neighbor")
	project := &ioriv1.ListTargetsRequest{ProjectId: fixtureProject}
	exact := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}

	assign := func() httpResult {
		const request = `{"controllerSubjectId":"controller-a","expectedGeneration":"0"}`
		return callHTTP(ctx, public.Client(), public.URL, http.MethodPost, assignPath, request, "installation-controller-assignment", fixtureToken)
	}
	requireProjects := func(want ...string) {
		t.Helper()
		page, err := controller.ListAssignedProjects(machine, &ioriv1.ListAssignedProjectsRequest{})
		if err != nil || !slices.Equal(page.GetProjectIds(), want) || page.GetNextPageToken() != "" {
			t.Fatalf("installation Projects = %v, %v, want %v", page, err, want)
		}
	}
	requireProtectedDenial := func() {
		t.Helper()
		if _, err := controller.GetTarget(machine, exact); status.Code(err) != codes.NotFound {
			t.Fatalf("exact target without the required Project or profile = %v", err)
		}
		if _, err := controller.ReportAssignmentBarrier(machine, &ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: fixtureEnvironment}); status.Code(err) != codes.NotFound {
			t.Fatalf("barrier API without the required Project or profile = %v", err)
		}
		if _, err := controller.ReportStatus(machine, &ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment}); status.Code(err) != codes.NotFound {
			t.Fatalf("status API without the required Project or profile = %v", err)
		}
	}

	requireProjects()
	assign().fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	if state, err := repo.ReadAssignment(ctx, address); err != nil || state.Latest != nil {
		t.Fatalf("assignment without the Project grant = %+v, %v", state, err)
	}
	requireProtectedDenial()

	authorities.denyProject.Store(false)
	requireProjects()
	authorities.denyTarget.Store(true)
	assign().fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authorities.denyTarget.Store(false)
	saved := new(operation.Operation)
	assign().decode(t, saved)
	state, err := repo.ReadAssignment(ctx, address)
	if err != nil || state.Latest == nil || state.Latest.ControllerHomeAccountID != home ||
		state.Latest.ControllerSubjectID != controllerA || state.Latest.Generation != 1 || state.Current != nil || state.Active != nil {
		t.Fatalf("first personal Account assignment = %+v, %v", state, err)
	}
	requireProjects(fixtureProject)
	page, err := controller.ListTargets(machine, project)
	if err != nil || len(page.GetTargets()) != 1 || page.GetTargets()[0].GetAddress().GetAccountId() != fixtureAccount {
		t.Fatalf("personal Account targets = %v, %v", page, err)
	}
	target, err := controller.GetTarget(machine, exact)
	if err != nil || target.GetPlanState() != "usable" || target.GetTarget().GetMode() != "pending_barrier" ||
		target.GetTarget().GetRevision() != 0 || target.GetTarget().GetAddress().GetAccountId() != fixtureAccount {
		t.Fatalf("first personal Account target = %v, %v", target, err)
	}
	if _, err := controller.GetTarget(machine, &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment}); status.Code(err) != codes.NotFound {
		t.Fatalf("unassigned neighboring Environment = %v", err)
	}
	if page, err := neighbor.ListTargets(neighborMachine, project); err != nil || len(page.GetTargets()) != 0 {
		t.Fatalf("different controller's targets = %v, %v", page, err)
	}
	for _, identity := range [][2]string{{fixtureAccount, controllerA}, {home, controllerB}} {
		candidates, err := repo.ListInstallationControllerProjects(ctx, identity[0], identity[1], "", 10)
		if err != nil || len(candidates) != 0 {
			t.Fatalf("other home or controller can discover installation candidates: %v, %v", candidates, err)
		}
	}

	authorities.denyProject.Store(true)
	requireProjects()
	if _, err := controller.ListTargets(machine, project); status.Code(err) != codes.NotFound {
		t.Fatalf("targets after Project grant withdrawal = %v", err)
	}
	requireProtectedDenial()
	authorities.denyProject.Store(false)

	authorities.installationProjects.Store(false)
	requireProjects()
	page, err = controller.ListTargets(machine, project)
	if err != nil || len(page.GetTargets()) != 0 {
		t.Fatalf("foreign assignment on ordinary Account profile = %v, %v", page, err)
	}
	requireProtectedDenial()
	if evidence.calls.Load() != 0 {
		t.Fatal("an unavailable Project or profile reached the protected evidence owner")
	}
	var bucketAccount string
	if err := admin.QueryRow(ctx, `SELECT account_id FROM iori.request_quotas
		WHERE subject_id = $1 AND project_id = '' AND NOT mutation`, "service_account:"+controllerA).Scan(&bucketAccount); err != nil || bucketAccount != home {
		t.Fatalf("installation discovery quota Account = %q, %v, want %q", bucketAccount, err, home)
	}

	// Model a local profile for the same subject with a live Project grant.
	// Its Account index contains the foreign assignment in this Project.
	authorities.installationHomeAccount.Store(nil)
	requireProjects()

	// The fixed planner supplies an ordinary legacy assignment in the same
	// Project. The installation profile must see only its flagged assignment.
	authorities.installationHomeAccount.Store(&home)
	authorities.installationProjects.Store(true)
	const legacyBody = `{"controllerSubjectId":"controller-a","expectedGeneration":"0"}`
	callHTTP(ctx, public.Client(), public.URL, http.MethodPost, secondPath+":assignController", legacyBody,
		"installation-neighbor-legacy-assignment", fixtureToken).decode(t, new(operation.Operation))
	legacy := &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment}
	page, err = controller.ListTargets(machine, project)
	if err != nil || len(page.GetTargets()) != 1 || page.GetTargets()[0].GetAddress().GetEnvironmentId() != fixtureEnvironment {
		t.Fatalf("installation profile exposed an ordinary legacy target: %v, %v", page, err)
	}
	if _, err := controller.GetTarget(machine, legacy); status.Code(err) != codes.NotFound {
		t.Fatalf("installation GetTarget exposed an ordinary legacy target: %v", err)
	}
	legacyBarrier := &ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: secondEnvironment}
	if _, err := controller.ReportAssignmentBarrier(machine, legacyBarrier); status.Code(err) != codes.NotFound {
		t.Fatalf("installation report reached an ordinary legacy target: %v", err)
	}

	authorities.installationProjects.Store(false)
	page, err = controller.ListTargets(machine, project)
	if err != nil || len(page.GetTargets()) != 1 || page.GetTargets()[0].GetAddress().GetEnvironmentId() != secondEnvironment {
		t.Fatalf("ordinary profile lost its exact legacy target: %v, %v", page, err)
	}
	if target, err := controller.GetTarget(machine, legacy); err != nil || target.GetPlanState() != "usable" {
		t.Fatalf("ordinary profile could not read its exact legacy target: %v, %v", target, err)
	}
	if _, err := controller.ReportAssignmentBarrier(machine, legacyBarrier); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ordinary profile did not reach legacy barrier validation: %v", err)
	}
}
