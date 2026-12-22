// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestD6FixedPlacementRouteRetirements(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const database, apiRole, placementRole = "iori_d6_route_placement_test", "iori_d6_route_api", "iori_d6_route_planner"
	admin := newTestDatabase(t, socket, database)
	cluster := testPool(t, socket, "iori_dl01_admin")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(ctx, `DROP ROLE IF EXISTS iori_d6_route_api, iori_d6_route_planner`); err != nil {
			t.Errorf("drop D6 route fixture roles: %v", err)
		}
	})
	mustExec(t, cluster, `DO $$ BEGIN
		PERFORM pg_advisory_xact_lock(20261205160000);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_placement_runtime') THEN
			CREATE ROLE iori_placement_runtime NOLOGIN;
		END IF;
	END $$`)
	mustExec(t, admin, `CREATE ROLE iori_d6_route_planner LOGIN IN ROLE iori_placement_runtime`)
	mustExec(t, admin, `CREATE ROLE iori_d6_route_api LOGIN IN ROLE iori_runtime`)
	mustExec(t, admin, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_placement_runtime`)
	bindings, err := os.ReadFile("../../deploy/postgresql/20261205160000_placement_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, admin, string(bindings), pgx.QueryExecModeSimpleProtocol)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'route-placement',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	auth := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	seals, err := placementseal.Open(ctx, testPoolInDB(t, socket, placementRole, database).Config(), auth)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seals.Close)
	const reader = "spiffe://fixture.iori/services/iori-placement"
	const placementPeer = "spiffe://fixture.iori/owners/placement"
	const routePeer = "spiffe://fixture.iori/owners/routes"
	const routeVersion = "v1"
	routeA := store.FenceTarget{Kind: "routes", TargetID: fixtureRouteA}
	routeB := store.FenceTarget{Kind: "routes", TargetID: fixtureRouteB}
	workload := store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{routeA, routeB, workload})
	if !ok {
		t.Fatal("invalid placement target fixture")
	}
	profile := effectreadback.FixedPlacementProfile{
		Address: effectreadback.FixedPlacementAddress{
			AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment,
		},
		Readers: []string{reader}, Controllers: []string{controllerA, controllerB},
		Targets: targets, WorkloadTargetID: workload.TargetID,
		Routes: []effectreadback.FixedPlacementRoute{
			{RouteID: fixtureRouteA, RouteVersion: routeVersion, TargetID: routeA.TargetID},
			{RouteID: fixtureRouteB, RouteVersion: routeVersion, TargetID: routeB.TargetID},
		},
	}
	var placementHandler atomic.Pointer[http.Handler]
	approve := func(entries ...effectreadback.FixedPlacementRetiredRoute) {
		t.Helper()
		profile.RetiredRoutes = append(profile.RetiredRoutes, entries...)
		handler, err := effectreadback.NewPlacementOwner(ctx, fenceAudience, time.Second,
			[]effectreadback.FixedPlacementProfile{profile}, seals)
		if err != nil {
			t.Fatal(err)
		}
		placementHandler.Store(&handler)
	}
	approve()
	var resolveCalls, routeReads atomic.Int64
	placement, roots, cert := serveD6MTLSOwner(t, placementPeer, reader, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/resolve-read-targets" {
			resolveCalls.Add(1)
		}
		(*placementHandler.Load()).ServeHTTP(w, req)
	})
	connection := ownerhttp.Config{Origin: placement.URL, PeerURI: placementPeer, RootCAs: roots,
		ClientCertificate: cert, Timeout: 2 * time.Second}
	auth.planner, err = effectreadback.NewAssignmentPlanner(fenceAudience, connection, targets)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := effectreadback.NewPlacement(fenceAudience, connection)
	if err != nil {
		t.Fatal(err)
	}
	var expectedRead atomic.Pointer[ioriv1.StatusReport]
	routeServer, routeRoots, routeCert := serveD6MTLSOwner(t, routePeer, reader, func(w http.ResponseWriter, req *http.Request) {
		routeReads.Add(1)
		serveD6RetiredRoute(w, req, routeA, digest, expectedRead.Load())
	})
	evidence, err := effectreadback.New(effectreadback.Config{
		InstallationID: fenceAudience,
		Owners: []effectreadback.OwnerConfig{{
			ID: "routes", Origin: routeServer.URL, PeerURI: routePeer, RootCAs: routeRoots, ClientCertificate: routeCert,
		}},
		Targets: []effectreadback.TargetBinding{{Target: routeA, OwnerID: "routes"}},
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := store.New(testPoolInDB(t, socket, apiRole, database), auth)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, auth, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	svc, err = svc.WithRouteReferences(new(routeAuthorityFixture))
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithStatusReports(repo, evidence)
	if err != nil {
		t.Fatal(err)
	}
	public := serveAssignmentHTTPS(t, svc, auth)
	privateA, privateB := serveAssignmentControllers(t, svc, auth)
	a, b := ioriv1.NewInternalControllerServiceClient(privateA), ioriv1.NewInternalControllerServiceClient(privateB)
	selector := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, body, key, fixtureToken)
	}
	save := func(route string, port int, revision int64) {
		t.Helper()
		env := new(ioriv1.EnvironmentView)
		request(http.MethodGet, environmentPath, "", "").decode(t, env)
		body := replaceBody(routeWebSpec(port, route, routeVersion), env.GetWritePrecondition())
		op := new(operation.Operation)
		request(http.MethodPost, environmentPath+":replaceSpec", body, fmt.Sprintf("d6-route-replace-spec-%d", revision)).decode(t, op)
		assertReceipt(t, op, "saved", revision)
	}
	assign := func(controller string, generation int64, key string) httpResult {
		return request(http.MethodPost, assignPath,
			fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"%d"}`, controller, generation), key)
	}
	getTarget := func(client ioriv1.InternalControllerServiceClient, subject string, generation, revision int64) *ioriv1.ControllerTarget {
		t.Helper()
		target, err := client.GetTarget(barrierActor(ctx, subject, ""), selector)
		if err != nil || target.GetPlanState() != "usable" || target.GetTarget().GetGeneration() != generation ||
			target.GetTarget().GetRevision() != revision || target.GetProtectedTargetsDigest() != digest ||
			len(target.GetProtectedTargets()) != len(targets) {
			t.Fatalf("target for generation %d revision %d = %v (%v)", generation, revision, target, err)
		}
		return target
	}
	activate := func(client ioriv1.InternalControllerServiceClient, subject string, generation, revision int64) {
		t.Helper()
		target := getTarget(client, subject, generation, revision)
		op, err := client.ReportAssignmentBarrier(barrierActor(ctx, subject, fmt.Sprintf("d6-route-barrier-%d", generation)),
			fences.report(t, target, revision, time.Minute))
		checkBarrierReceipt(t, op, err, generation)
	}
	var lastTime time.Time
	report := func(generation, revision, sequence, removed, fence int64) *ioriv1.StatusReport {
		observed := time.Now().UTC().Truncate(time.Millisecond)
		if !observed.After(lastTime) {
			observed = lastTime.Add(time.Millisecond)
		}
		lastTime = observed
		result := &ioriv1.StatusReport{AssignmentGeneration: generation, SpecRevision: revision, Sequence: sequence,
			ObservedAt: timestamppb.New(observed),
			Components: []*ioriv1.ComponentObservation{{ComponentId: "catalog", Kind: "web", State: "pending"}},
		}
		if removed != 0 {
			claim := &ioriv1.RouteRetirementObservation{
				Ref: &ioriv1.ExternalRef{Id: fixtureRouteA, Version: routeVersion}, RemovedAtRevision: removed,
				DestinationSnapshotId:            fmt.Sprintf("d6-route-%d-%d-%d", generation, revision, sequence),
				ActiveDestinationsForEnvironment: proto.Int32(0), UnattributedDestinationCount: proto.Int32(0),
			}
			if fence != 0 {
				claim.InstalledFenceRevision = proto.Int64(fence)
			}
			result.RouteRetirements = []*ioriv1.RouteRetirementObservation{claim}
		}
		return result
	}
	submit := func(client ioriv1.InternalControllerServiceClient, subject, key string, input *ioriv1.StatusReport) (*operation.Operation, error) {
		return client.ReportStatus(barrierActor(ctx, subject, key),
			&ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: input})
	}
	requireStatus := func(client ioriv1.InternalControllerServiceClient, subject, key string, input *ioriv1.StatusReport, result string) {
		t.Helper()
		expectedRead.Store(input)
		op, err := submit(client, subject, key, input)
		receipt := new(ioriv1.StatusReceipt)
		if err != nil || !op.GetDone() || op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != result ||
			receipt.GetAssignmentGeneration() != input.GetAssignmentGeneration() || receipt.GetSpecRevision() != input.GetSpecRevision() ||
			receipt.GetSequence() != input.GetSequence() {
			t.Fatalf("status receipt = %v (%v), want %s", op, err, result)
		}
	}
	stored := func() [7]int {
		t.Helper()
		var rows [7]int
		err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM iori.assignment_generations),
			(SELECT count(*) FROM iori.assignment_activations), (SELECT count(*) FROM iori.operation_receipts),
			(SELECT count(*) FROM iori.audit_events), (SELECT count(*) FROM iori.status_observations),
			(SELECT count(*) FROM iori.status_route_observations), (SELECT count(*) FROM iori.route_retirements)`).
			Scan(&rows[0], &rows[1], &rows[2], &rows[3], &rows[4], &rows[5], &rows[6])
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	requireDeniedRead := func(client ioriv1.InternalControllerServiceClient, subject, key string, input *ioriv1.StatusReport) {
		t.Helper()
		expectedRead.Store(input)
		before, beforeResolve, beforeRead := stored(), resolveCalls.Load(), routeReads.Load()
		op, err := submit(client, subject, key, input)
		checkBarrierFailure(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		if op != nil || stored() != before || resolveCalls.Load() != beforeResolve+1 || routeReads.Load() != beforeRead {
			t.Fatalf("refused retirement changed stored state or reached its effect owner: %v", op)
		}
	}
	lastFirstObservation := func() *ioriv1.UserObservation {
		t.Helper()
		view := new(ioriv1.RevisionStatus)
		request(http.MethodGet, statusPath+"?revision=1", "", "").decode(t, view)
		return view.GetLastObservation()
	}
	requireRetirement := func(target *ioriv1.ControllerTarget, route string, removed int64) {
		t.Helper()
		items := target.GetRouteRetirements()
		if len(items) != 1 || items[0].GetRef().GetId() != route ||
			items[0].GetRef().GetVersion() != routeVersion || items[0].GetRemovedAtRevision() != removed {
			t.Fatalf("open retirement = %v, want %s/%s at revision %d", items, route, routeVersion, removed)
		}
	}
	episode := func(route string, removed, generation, revision int64) effectreadback.FixedPlacementRetiredRoute {
		return effectreadback.FixedPlacementRetiredRoute{RouteID: route, RouteVersion: routeVersion,
			RemovedAtRevision: strconv.FormatInt(removed, 10), Generation: strconv.FormatInt(generation, 10),
			SpecRevision: strconv.FormatInt(revision, 10)}
	}
	save(fixtureRouteA, 8080, 1)
	assign(controllerA, 0, "d6-route-first-assignment").decode(t, new(operation.Operation))
	activate(a, controllerA, 1, 1)
	requireStatus(a, controllerA, "d6-route-baseline", report(1, 1, 1, 0, 0), "accepted")
	baseline := lastFirstObservation()
	if baseline == nil {
		t.Fatal("the first observation was not projected")
	}
	save(fixtureRouteB, 8080, 2)
	requireRetirement(getTarget(a, controllerA, 1, 2), fixtureRouteA, 2)
	pending := report(1, 2, 2, 2, 0)
	const firstStatusKey = "d6-route-first-retirement"
	requireDeniedRead(a, controllerA, firstStatusKey, pending)
	if !proto.Equal(lastFirstObservation(), baseline) {
		t.Fatal("the refused retirement changed the previous observation")
	}

	approve(episode(fixtureRouteA, 2, 1, 2))
	requireStatus(a, controllerA, firstStatusKey, pending, "accepted")
	if routeReads.Load() != 1 {
		t.Fatal("confirmed retirement did not reach its effect owner")
	}
	// The new controller has a valid current plan. The resolver must still
	// require its own evidence for the historical report's generation and revision.
	save(fixtureRouteB, 8081, 3)
	approve(episode(fixtureRouteA, 2, 2, 3))
	assign(controllerB, 1, "d6-route-handoff").decode(t, new(operation.Operation))
	activate(b, controllerB, 2, 3)
	save(fixtureRouteA, 8080, 4)
	requireRetirement(getTarget(b, controllerB, 2, 4), fixtureRouteB, 4)
	historical := report(2, 2, 1, 2, 0)
	const historyKey = "d6-route-historical"
	requireDeniedRead(b, controllerB, historyKey, historical)
	approve(episode(fixtureRouteA, 2, 2, 2))
	requireStatus(b, controllerB, historyKey, historical, "accepted_history")
	if routeReads.Load() != 2 {
		t.Fatal("confirmed historical scope did not reach its effect owner")
	}
	requireRetirement(getTarget(b, controllerB, 2, 4), fixtureRouteB, 4)

	save(fixtureRouteB, 8080, 5)
	requireRetirement(getTarget(b, controllerB, 2, 5), fixtureRouteA, 5)
	final := report(2, 5, 2, 5, 5)
	const secondStatusKey = "d6-route-second-retirement"
	// A placement entry for the earlier episode in the same scope cannot
	// authorize the new removal, even though both episodes reference A/v1.
	approve(episode(fixtureRouteA, 2, 2, 5))
	requireDeniedRead(b, controllerB, secondStatusKey, final)
	approve(episode(fixtureRouteA, 5, 2, 5))
	requireStatus(b, controllerB, secondStatusKey, final, "accepted")
	var restored, settled int64
	err = admin.QueryRow(ctx, `SELECT
		(SELECT restored_at_revision FROM iori.route_retirements WHERE route_id = $1 AND removed_at_revision = 2),
		(SELECT settled_at_revision FROM iori.route_retirements WHERE route_id = $1 AND removed_at_revision = 5)`,
		fixtureRouteA).Scan(&restored, &settled)
	if err != nil || restored != 4 || settled != 5 || routeReads.Load() != 3 {
		t.Fatalf("first episode restored at %d and second settled at %d (%v), route reads = %d",
			restored, settled, err, routeReads.Load())
	}
}

func serveD6RetiredRoute(w http.ResponseWriter, req *http.Request, target store.FenceTarget, digest string, report *ioriv1.StatusReport) {
	var packet struct {
		Version   int            `json:"version"`
		RequestID string         `json:"requestId"`
		Scope     map[string]any `json:"scope"`
		Items     []struct {
			ItemID   string            `json:"itemId"`
			Kind     string            `json:"kind"`
			Target   store.FenceTarget `json:"target"`
			Selector struct {
				Ref struct {
					ID      string `json:"id"`
					Version string `json:"version"`
				} `json:"ref"`
				RemovedAtRevision string `json:"removedAtRevision"`
				SnapshotID        string `json:"destinationSnapshotId"`
			} `json:"selector"`
		} `json:"items"`
	}
	if len(report.GetRouteRetirements()) != 1 || req.Method != http.MethodPost || req.URL.Path != "/v1/readback" ||
		req.Header.Get("Authorization") != "" || json.NewDecoder(req.Body).Decode(&packet) != nil ||
		packet.Version != 1 || packet.RequestID == "" || len(packet.Items) != 1 {
		http.Error(w, "unexpected route owner request", http.StatusBadRequest)
		return
	}
	claim, item := report.GetRouteRetirements()[0], packet.Items[0]
	generation, revision := strconv.FormatInt(report.GetAssignmentGeneration(), 10), strconv.FormatInt(report.GetSpecRevision(), 10)
	address, _ := packet.Scope["address"].(map[string]any)
	if item.ItemID == "" || item.Kind != statusevidence.KindRetiredRoute || item.Target != target ||
		item.Selector.Ref.ID != claim.GetRef().GetId() || item.Selector.Ref.Version != claim.GetRef().GetVersion() ||
		item.Selector.RemovedAtRevision != strconv.FormatInt(claim.GetRemovedAtRevision(), 10) ||
		item.Selector.SnapshotID != claim.GetDestinationSnapshotId() || packet.Scope["installationId"] != fenceAudience ||
		packet.Scope["assignmentGeneration"] != generation || packet.Scope["specRevision"] != revision ||
		packet.Scope["protectedTargetsDigest"] != digest || address["accountId"] != fixtureAccount ||
		address["projectId"] != fixtureProject || address["applicationId"] != fixtureApplication || address["environmentId"] != fixtureEnvironment {
		http.Error(w, "unexpected route owner scope or selector", http.StatusBadRequest)
		return
	}
	data := map[string]any{
		"ref": item.Selector.Ref, "removedAtRevision": item.Selector.RemovedAtRevision,
		"edgeConfigVersion": "fixture-edge-retired", "destinations": []any{},
	}
	if fence := claim.GetInstalledFenceRevision(); fence != 0 {
		data["installedFence"] = map[string]string{"generation": generation, "revision": strconv.FormatInt(fence, 10)}
	}
	observed := report.GetObservedAt().AsTime().Format(d6WireTime)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": packet.Version, "requestId": packet.RequestID, "scope": packet.Scope,
		"results": []map[string]any{{
			"itemId": item.ItemID, "target": item.Target, "kind": item.Kind, "result": statusevidence.Confirmed,
			"value": map[string]any{"snapshotId": item.Selector.SnapshotID, "measuredAt": observed, "readAt": observed, "data": data},
		}},
	})
}
