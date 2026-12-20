// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestD6InstallationJobAssignment(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const database, runtime = "iori_installation_job", "iori_installation_job_runtime"
	ctx := t.Context()
	home := "acc-00000000000000042"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_installation_job_runtime LOGIN IN ROLE iori_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'jobs',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'run',true), ($1,$2,$3,$5,'neighbor',true)`,
		fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, secondEnvironment)

	jobTarget := store.FenceTarget{Kind: "jobs", TargetID: "fixture-job-owner"}
	workloadTarget := store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
	authorities := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	authorities.installationHomeAccount.Store(&home)
	authorities.installationProjects.Store(true)
	authorities.controllerPermission = func(_ context.Context, actor access.Actor, controller, project, environment string) (bool, error) {
		return actor.SubjectID == "user:dl01" && controller == controllerA && project == fixtureProject && environment == fixtureEnvironment &&
			!authorities.denyTarget.Load(), nil
	}
	resolver, planner, err := effectreadback.NewLocalPlacement(ctx, effectreadback.LocalPlacementConfig{
		InstallationID: fenceAudience, Catalogue: []store.FenceTarget{jobTarget, workloadTarget},
		InitialWorkload: &effectreadback.InitialWorkloadPlacement{
			AccountID: home, ControllerID: controllerA, TargetID: workloadTarget.TargetID, JobTargetID: jobTarget.TargetID,
			InstallationProjects: true,
			ControllerAvailable:  func(context.Context) (bool, error) { return authorities.installationProjects.Load(), nil },
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorities.planner = planner
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fences := barrierFixture{signers: map[string]ed25519.PrivateKey{jobTarget.TargetID: privateKey}}
	fences.verifier, err = fenceproof.NewVerifier(fenceAudience, []fenceproof.TrustedKey{{
		Issuer: jobTarget.TargetID, KeyID: fenceKeyID, PublicKey: publicKey,
		Scopes: []fenceproof.Scope{{Kind: jobTarget.Kind, TargetID: jobTarget.TargetID, Mechanism: fenceMechanism}},
	}})
	if err != nil {
		t.Fatal(err)
	}

	repo, err := store.New(testPoolInDB(t, socket, runtime, database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	svc := assignmentService(t, repo, authorities, fences, service.SpecRules{
		CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, SelectWriteVersion: spec.WriteVersion,
	})
	public := serveAssignmentHTTPS(t, svc, authorities)
	private, foreign := serveAssignmentControllers(t, svc, authorities)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	neighbor := ioriv1.NewInternalControllerServiceClient(foreign)
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}

	replace := func(declaration, attempt string) {
		t.Helper()
		view := new(ioriv1.EnvironmentView)
		callHTTP(ctx, public.Client(), public.URL, http.MethodGet, environmentPath, "", "", fixtureToken).decode(t, view)
		callHTTP(ctx, public.Client(), public.URL, http.MethodPost, environmentPath+":replaceSpec", replaceBody(declaration, view.GetWritePrecondition()),
			"installation-job-declaration-"+attempt, fixtureToken).decode(t, new(operation.Operation))
	}
	job := func(run string) string {
		return `{"schemaVersion":"1","components":[{"componentId":"catalog","kind":"job","runKey":"` + run +
			`","image":"registry.example.com/shop/catalog@sha256:` + strings.Repeat("a", 64) + `"}]}`
	}
	replace(job("first"), "first")
	assign := func() httpResult {
		return callHTTP(ctx, public.Client(), public.URL, http.MethodPost, assignPath,
			`{"controllerSubjectId":"controller-a","expectedGeneration":"0"}`, "installation-job-assignment", fixtureToken)
	}
	authorities.denyTarget.Store(true)
	assign().fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authorities.denyTarget.Store(false)
	assignment := new(operation.Operation)
	assign().decode(t, assignment)
	replay := new(operation.Operation)
	assign().decode(t, replay)
	if !proto.Equal(assignment, replay) {
		t.Fatal("the installation Job assignment changed on replay")
	}
	current, err := repo.ReadAssignment(ctx, address)
	if err != nil || current.Latest == nil || current.Latest.InitialJobComponent != "catalog" || current.Latest.InitialWorkloadPlacement ||
		current.Latest.ControllerHomeAccountID != home || current.Active != nil ||
		!slices.Equal(current.Latest.Targets, []store.FenceTarget{jobTarget}) {
		t.Fatalf("pending installation Job assignment = %+v, %v", current, err)
	}
	exact := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	readTarget := func(mode string, revision int64) *ioriv1.ControllerTarget {
		t.Helper()
		target, err := controller.GetTarget(barrierActor(ctx, controllerA, "job-target-read"), exact)
		if err != nil || target.GetPlanState() != "usable" || target.GetTarget().GetMode() != mode || target.GetCurrent().GetRevision() != revision {
			t.Fatalf("Job target = %v, %v", target, err)
		}
		return target
	}
	pending := readTarget("pending_barrier", 1)
	if _, err := neighbor.GetTarget(barrierActor(ctx, controllerB, "job-foreign-reader"), exact); status.Code(err) != codes.NotFound {
		t.Fatalf("Job target disclosed to another controller: %v", err)
	}
	replace(job("second"), "second")
	submit := func(key string, report *ioriv1.ReportAssignmentBarrierRequest) error {
		_, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "installation-"+key), report)
		return err
	}
	stale := fences.report(t, pending, 1, time.Minute)
	checkBarrierFailure(t, submit("job-stale-barrier", stale), codes.FailedPrecondition, "BARRIER_MISMATCH")
	pending = readTarget("pending_barrier", 2)
	valid := fences.report(t, pending, 2, time.Minute)
	otherEnvironment := proto.CloneOf(pending)
	otherEnvironment.Target.Address.EnvironmentId = secondEnvironment
	wrong := fences.report(t, otherEnvironment, 2, time.Minute)
	wrong.EnvironmentId = fixtureEnvironment
	checkBarrierFailure(t, submit("job-neighbor-barrier", wrong), codes.InvalidArgument, "EVIDENCE_INVALID")
	if err := submit("job-current-barrier", valid); err != nil {
		t.Fatal(err)
	}
	active := readTarget("active", 2)
	component := active.GetCurrent().GetSpec().GetComponents()[0]
	if component.GetRunKey() != "second" || component.GetComponentId() != "catalog" || !strings.Contains(component.GetImage(), "@sha256:") {
		t.Fatalf("active Job changed definition: %v", component)
	}
	authority, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{
		Scope:        jobledger.Scope{InstallationID: fenceAudience, OwnerID: jobTarget.TargetID, TargetID: jobTarget.TargetID, Address: address},
		ControllerID: controllerA, ControllerHomeAccountID: home, InitialJobComponent: "catalog", ClusterID: "fixture-cluster", NamespaceUID: "fixture-namespace",
		Targets: installationJobAuthorityTarget{controller: controller, home: home},
	})
	if err != nil {
		t.Fatal(err)
	}
	definition, err := authority.ReadCurrentJobDefinition(ctx, "catalog")
	if err != nil || definition.Key.RunKey != "second" || definition.Gate.Pair.Revision != 2 ||
		definition.DefinitionDigest != active.GetCurrent().GetComponentFingerprints()[0].GetFingerprint() {
		t.Fatalf("Job owner resolved the wrong accepted run: %+v, %v", definition.Key, err)
	}
	if err := authority.AuthorizeRun(ctx, definition.Gate, definition.Key, definition.DefinitionDigest); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("Job owner admitted a run without a live federation enrollment: %v", err)
	}
	read := statusevidence.ReadRequest{
		Scope:            statusevidence.Scope{Address: address, AssignmentGeneration: 1, SpecRevision: 2, ProtectedTargetsDigest: active.GetProtectedTargetsDigest()},
		ProtectedTargets: []store.FenceTarget{jobTarget}, InitialJobComponent: current.Latest.InitialJobComponent,
		Items: []statusevidence.ReadItem{{ID: "job", Kind: statusevidence.KindJob, ComponentID: "catalog", RunKey: "second",
			RunDefinitionDigest: definition.DefinitionDigest, ExecutionEvidenceRef: "fixture-receipt"}},
	}
	selection, err := resolver.ResolveReadTargets(ctx, read)
	if err != nil || !slices.Equal(selection, []effectreadback.TargetSelection{{ItemID: "job", Target: jobTarget}}) {
		t.Fatalf("installation Job status resolved the wrong reader: %v, %v", selection, err)
	}
	read.Items[0].ComponentID = "neighbor"
	if selection, err := resolver.ResolveReadTargets(ctx, read); selection != nil || err == nil {
		t.Fatalf("Job status read escaped the installed component: %v, %v", selection, err)
	}
	if err := submit("job-current-barrier", valid); err != nil {
		t.Fatalf("barrier replay lost the accepted Job assignment: %v", err)
	}
	replace(webSpec(8080), "third")
	changed, err := controller.GetTarget(barrierActor(ctx, controllerA, "job-target-changed"), exact)
	if err != nil || changed.GetPlanState() != "outdated" {
		t.Fatalf("changed Job component retained the installed placement: %v, %v", changed, err)
	}
}

type installationJobAuthorityTarget struct {
	controller ioriv1.InternalControllerServiceClient
	home       string
}

func (t installationJobAuthorityTarget) BoundController() (string, string) {
	return controllerA, t.home
}

func (t installationJobAuthorityTarget) GetTarget(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
	return t.controller.GetTarget(barrierActor(ctx, controllerA, "installation-job-authority"), &ioriv1.GetTargetRequest{EnvironmentId: id})
}
