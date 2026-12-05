// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestD6FixedPlacementOwnerHandoff(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database, login = "iori_placement_owner_test", "iori_placement_api_runtime"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_placement_api_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_placement_api_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'placement',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true),($1,$2,$3,$5,'production',true)`, fixtureAccount, fixtureProject,
		fixtureApplication, fixtureEnvironment, secondEnvironment)

	const reader = "spiffe://fixture.iori/services/iori-placement"
	const owner = "spiffe://fixture.iori/owners/placement"
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject,
		ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}
	workload := store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
	previous := store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-b"}
	targets, digest, valid := store.CanonicalFenceTargets([]store.FenceTarget{workload, previous})
	if !valid {
		t.Fatal("invalid fixture inventory")
	}
	sql, err := os.ReadFile("../../deploy/postgresql/20261205160000_placement_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	// The placement login has only its external ledger privileges, independently of API storage.
	mustExec(t, testPool(t, socket, "iori_dl01_admin"), `DO $$ BEGIN
		PERFORM pg_advisory_xact_lock(20261205160000);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_placement_runtime') THEN
			CREATE ROLE iori_placement_runtime NOLOGIN;
		END IF;
	END $$`)
	mustExec(t, admin, `CREATE ROLE iori_placement_planner LOGIN IN ROLE iori_placement_runtime`)
	mustExec(t, admin, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_placement_runtime`)
	mustExec(t, admin, string(sql), pgx.QueryExecModeSimpleProtocol)
	authorities := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	seals, err := placementseal.Open(ctx, testPoolInDB(t, socket, "iori_placement_planner", database).Config(), authorities)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seals.Close)
	profiles := []effectreadback.FixedPlacementProfile{{
		Address: effectreadback.FixedPlacementAddress(address), Readers: []string{reader},
		Controllers: []string{controllerA, controllerB}, Targets: targets, WorkloadTargetID: workload.TargetID,
	}}
	handler, err := effectreadback.NewPlacementOwner(ctx, fenceAudience, time.Second, profiles, seals)
	if err != nil {
		t.Fatal(err)
	}
	remapped := profiles[0]
	remapped.WorkloadTargetID = previous.TargetID
	if reopened, err := effectreadback.NewPlacementOwner(ctx, fenceAudience, time.Second,
		[]effectreadback.FixedPlacementProfile{remapped}, seals); err == nil || reopened != nil {
		t.Fatal("a restarted placement owner could redirect the same target inventory")
	}
	placement, roots, certificate := serveD6MTLSOwner(t, owner, reader, handler.ServeHTTP)
	connection := ownerhttp.Config{Origin: placement.URL, PeerURI: owner, RootCAs: roots,
		ClientCertificate: certificate, Timeout: 2 * time.Second}
	planner, err := effectreadback.NewAssignmentPlanner(fenceAudience, connection, targets)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := effectreadback.NewPlacement(fenceAudience, connection)
	if err != nil {
		t.Fatal(err)
	}
	authorities.planner = planner
	repo, err := store.New(testPoolInDB(t, socket, login, database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, authorities, fences, service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	public := serveAssignmentHTTPS(t, svc, authorities)
	privateA, privateB := serveAssignmentControllers(t, svc, authorities)
	a, b := ioriv1.NewInternalControllerServiceClient(privateA), ioriv1.NewInternalControllerServiceClient(privateB)
	post := func(path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, http.MethodPost, path, body, key, fixtureToken)
	}
	assign := func(path, subject, generation, key string) httpResult {
		return post(path, fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":%q}`, subject, generation), key)
	}

	assign(secondPath+":assignController", controllerA, "0", "fixed-placement-neighbor").
		fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	var neighborAssignments int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM iori.assignment_generations WHERE environment_id=$1`,
		secondEnvironment).Scan(&neighborAssignments); err != nil || neighborAssignments != 0 {
		t.Fatalf("unplaced neighbor wrote %d assignments: %v", neighborAssignments, err)
	}
	first := new(operation.Operation)
	assign(assignPath, controllerA, "0", "fixed-placement-first").decode(t, first)
	firstActor := barrierActor(ctx, controllerA, "fixed-placement-open-first")
	selector := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	before, err := a.GetTarget(firstActor, selector)
	if err != nil || before.GetPlanState() != "usable" || before.GetTarget().GetMode() != "pending_barrier" ||
		before.GetTarget().GetRevision() != 0 || len(before.GetProtectedTargets()) != 2 {
		t.Fatalf("initial placement: %v, %v", before, err)
	}
	view := new(ioriv1.EnvironmentView)
	callHTTP(ctx, public.Client(), public.URL, http.MethodGet, environmentPath, "", "", fixtureToken).decode(t, view)
	specReceipt := new(operation.Operation)
	post(environmentPath+":replaceSpec", replaceBody(webSpec(8080), view.GetWritePrecondition()), "fixed-placement-spec").decode(t, specReceipt)
	firstTarget, err := a.GetTarget(firstActor, selector)
	if err != nil || firstTarget.GetTarget().GetRevision() != 1 || firstTarget.GetPlanState() != "usable" {
		t.Fatalf("placement recheck on a declared spec: %v, %v", firstTarget, err)
	}
	activation, err := a.ReportAssignmentBarrier(firstActor, fences.report(t, firstTarget, 1, time.Minute))
	checkBarrierReceipt(t, activation, err, 1)

	const handoffKey = "fixed-placement-handoff"
	second, retry := new(operation.Operation), new(operation.Operation)
	assign(assignPath, controllerB, "1", handoffKey).decode(t, second)
	assign(assignPath, controllerB, "1", handoffKey).decode(t, retry)
	if !proto.Equal(second, retry) || second.GetId() == first.GetId() {
		t.Fatal("handoff failed to preserve the original operation on retry")
	}
	secondActor := barrierActor(ctx, controllerB, "fixed-placement-open-second")
	next, err := b.GetTarget(secondActor, selector)
	if err != nil || next.GetTarget().GetGeneration() != 2 || next.GetTarget().GetMode() != "pending_barrier" ||
		next.GetPlanState() != "usable" || len(next.GetProtectedTargets()) != len(targets) {
		t.Fatalf("handoff placement: %v, %v", next, err)
	}
	for i, target := range next.GetProtectedTargets() {
		if target.GetKind() != targets[i].Kind || target.GetTargetId() != targets[i].TargetID {
			t.Fatalf("protected universe changed during handoff: %v", next.GetProtectedTargets())
		}
	}
	activation, err = b.ReportAssignmentBarrier(secondActor, fences.report(t, next, 1, time.Minute))
	checkBarrierReceipt(t, activation, err, 2)

	read := statusevidence.ReadRequest{
		Scope:            statusevidence.Scope{Address: address, AssignmentGeneration: 2, SpecRevision: 1, ProtectedTargetsDigest: digest},
		ProtectedTargets: targets, Items: []statusevidence.ReadItem{{ID: "instances-1", Kind: statusevidence.KindInstances,
			ComponentID: "catalog", InstanceIDs: []string{"pod-a"}, ObservedAt: time.Now().UTC()}},
	}
	result, err := resolver.ResolveReadTargets(ctx, read)
	if err != nil || len(result) != 1 || result[0].Target != workload {
		t.Fatalf("read target does not resolve to the configured workload owner: %v, %v", result, err)
	}
	read.ProtectedTargets, read.Scope.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets(targets[:1])
	if partial, err := resolver.ResolveReadTargets(ctx, read); err == nil || len(partial) > 0 {
		t.Fatalf("resolve accepted a foreign inventory digest: %v, %v", partial, err)
	}
}
