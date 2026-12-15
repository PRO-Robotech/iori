// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const statusPath = environmentPath + "/status"

type statusOwnerFixture struct {
	expected  atomic.Pointer[statusOwnerSnapshot]
	afterRead atomic.Pointer[assignmentGate]
	offline   atomic.Bool
	calls     atomic.Int64
}

type statusOwnerSnapshot struct {
	scope               statusevidence.Scope
	observed            time.Time
	instance            statusevidence.Instance
	additionalInstances []statusevidence.Instance
	route               statusevidence.Route
	routeID             string
	retired             *statusevidence.Route
	retiredID           string
	retiredWorkload     *statusevidence.WorkloadRetirement
	retiredWorkloadID   string
}

func (a *statusOwnerFixture) ReadStatusEvidence(ctx context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
	a.calls.Add(1)
	expected := a.expected.Load()
	if a.offline.Load() || expected == nil || expected.scope != request.Scope {
		return statusevidence.ReadResult{}, access.ErrUnavailable
	}
	response := statusevidence.ReadResult{Scope: expected.scope}
	for _, item := range request.Items {
		evidence := statusevidence.ReadEvidence{
			ID: item.ID, Kind: item.Kind, Result: statusevidence.Confirmed,
			MeasuredAt: expected.observed, ReadAt: expected.observed,
			ValidFrom: expected.observed.Add(-time.Second), ValidThrough: expected.observed,
		}
		switch item.Kind {
		case statusevidence.KindInstances:
			evidence.Target = store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
			evidence.SnapshotID = "fixture-workload-batch"
			evidence.Instances = append([]statusevidence.Instance{expected.instance}, expected.additionalInstances...)
		case statusevidence.KindRoute:
			evidence.Target = store.FenceTarget{Kind: "routes", TargetID: expected.route.RouteID}
			evidence.SnapshotID, evidence.Route = expected.routeID, &expected.route
		case statusevidence.KindRetiredRoute:
			if expected.retired == nil {
				return statusevidence.ReadResult{}, access.ErrUnavailable
			}
			evidence.Target = store.FenceTarget{Kind: "routes", TargetID: expected.retired.RouteID}
			evidence.SnapshotID, evidence.Route = expected.retiredID, expected.retired
		case statusevidence.KindRetiredWorkload:
			if expected.retiredWorkload == nil {
				return statusevidence.ReadResult{}, access.ErrUnavailable
			}
			evidence.Target = store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-a"}
			evidence.SnapshotID, evidence.WorkloadRetirement = expected.retiredWorkloadID, expected.retiredWorkload
		default:
			return statusevidence.ReadResult{}, access.ErrUnavailable
		}
		response.Items = append(response.Items, evidence)
	}
	if err := a.afterRead.Swap(nil).block(ctx); err != nil {
		return statusevidence.ReadResult{}, err
	}
	return response, nil
}

func statusSnapshot(t *testing.T, target *ioriv1.ControllerTarget, sequence int64, observed time.Time) (*statusOwnerSnapshot, *ioriv1.StatusReport) {
	t.Helper()
	current := target.GetCurrent()
	address := target.GetTarget().GetAddress()
	cfg := current.GetSpec().GetComponents()[0]
	_, digest, _ := strings.Cut(cfg.GetImage(), "@")
	backend := statusevidence.Backend{ClusterID: "test-cluster", NamespaceUID: "fixture-namespace-uid", PodUID: "fixture-pod-uid"}
	instance := statusevidence.Instance{
		InstanceID: backend.PodUID, ImageDigest: digest, RuntimeImageDigest: digest,
		AppliedFingerprint: current.GetComponentFingerprints()[0].GetFingerprint(),
		Generation:         target.GetTarget().GetGeneration(), Revision: current.GetRevision(),
		Ready: true, RuntimeImageVerified: true, Backend: backend,
	}
	evidence := &ioriv1.InstanceEvidence{
		InstanceId: instance.InstanceID, Revision: instance.Revision, ImageDigest: instance.ImageDigest,
		RuntimeImageDigest: instance.RuntimeImageDigest, AppliedFingerprint: instance.AppliedFingerprint,
	}
	snapshotID := fmt.Sprintf("fixture-route-snapshot-%d-%d", instance.Generation, sequence)
	scope := statusevidence.Scope{
		Address: store.Address{AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(),
			ApplicationID: address.GetApplicationId(), EnvironmentID: address.GetEnvironmentId()},
		AssignmentGeneration: instance.Generation, SpecRevision: instance.Revision,
		ProtectedTargetsDigest: target.GetProtectedTargetsDigest(),
	}
	ref := cfg.GetRoute()
	route := statusevidence.Route{
		RouteID: ref.GetId(), RouteVersion: ref.GetVersion(), ComponentID: cfg.GetComponentId(),
		Endpoint: "https://catalog.example.test/", EdgeConfigVersion: "fixture-edge-configuration",
		InstalledFence: &statusevidence.Fence{Generation: instance.Generation, Revision: instance.Revision},
		Destinations:   []statusevidence.Destination{{ID: "fixture-destination", Accepting: true, Backend: backend, Instance: &instance}},
		Probe: &statusevidence.Probe{
			ID: "fixture-probe", SnapshotID: snapshotID, EdgeConfigVersion: "fixture-edge-configuration",
			Backend: backend, StartedAt: observed.Add(-time.Millisecond), CompletedAt: observed, TLSVerified: true, HTTPStatus: 200,
		},
	}
	report := &ioriv1.StatusReport{
		AssignmentGeneration: instance.Generation, SpecRevision: instance.Revision, Sequence: sequence,
		ObservedAt: timestamppb.New(observed), Components: []*ioriv1.ComponentObservation{{
			ComponentId: cfg.GetComponentId(), Kind: "web", State: "ready", ReadyInstances: []*ioriv1.InstanceEvidence{evidence},
			Route: &ioriv1.RouteEvidence{
				Ref: proto.CloneOf(ref), Endpoint: route.Endpoint, DestinationSnapshotId: snapshotID,
				ActiveDestinations: []*ioriv1.InstanceEvidence{proto.CloneOf(evidence)},
				ProbeHttpStatus:    proto.Int32(200), ProbeVerifiedRevision: proto.Int64(instance.Revision),
			},
		}},
	}
	return &statusOwnerSnapshot{scope: scope, observed: observed, instance: instance, route: route, routeID: snapshotID}, report
}

func (snapshot *statusOwnerSnapshot) addRetirement(report *ioriv1.StatusReport, requirement *ioriv1.RouteRetirement,
	snapshotID string, fence int64, serving *statusevidence.Instance) {
	ref := requirement.GetRef()
	snapshot.retiredID = snapshotID
	snapshot.retired = &statusevidence.Route{
		RouteID: ref.GetId(), RouteVersion: ref.GetVersion(), RemovedAtRevision: requirement.GetRemovedAtRevision(),
		EdgeConfigVersion: "fixture-retired-edge",
	}
	claim := &ioriv1.RouteRetirementObservation{
		Ref: proto.CloneOf(ref), RemovedAtRevision: requirement.GetRemovedAtRevision(),
		DestinationSnapshotId: snapshotID, ActiveDestinationsForEnvironment: proto.Int32(0),
		UnattributedDestinationCount: proto.Int32(0),
	}
	if fence > 0 {
		snapshot.retired.InstalledFence = &statusevidence.Fence{Generation: report.GetAssignmentGeneration(), Revision: fence}
		claim.InstalledFenceRevision = proto.Int64(fence)
	}
	if serving != nil {
		snapshot.retired.Destinations = []statusevidence.Destination{{
			ID: "fixture-retired-destination", Accepting: true, Backend: serving.Backend, Instance: serving,
		}}
		claim.ActiveDestinationsForEnvironment = proto.Int32(1)
		claim.ServingRevisions = []int64{serving.Revision}
	}
	report.RouteRetirements = []*ioriv1.RouteRetirementObservation{claim}
}

func TestW5StatusLifecycle(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	cluster := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL fixture required: %v", err)
	}
	const database, runtime = "iori_status_test", "iori_status_runtime"
	mustExec(t, cluster, `CREATE DATABASE iori_status_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_status_test`); err != nil {
			t.Errorf("drop status fixture database: %v", err)
		}
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_status_runtime`); err != nil {
			t.Errorf("drop status fixture role: %v", err)
		}
	})
	admin := testPoolInDB(t, socket, "iori_dl01_admin", database)
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	mustExec(t, cluster, `CREATE ROLE iori_status_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, cluster, `GRANT iori_runtime TO iori_status_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'status',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	auth := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	repo, err := store.New(testPoolInDB(t, socket, runtime, database), auth)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, auth, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	svc, err = svc.WithRouteReferences(new(routeAuthorityFixture))
	if err != nil {
		t.Fatal(err)
	}
	owners := new(statusOwnerFixture)
	svc, err = svc.WithStatusReports(repo, owners)
	if err != nil {
		t.Fatal(err)
	}
	public := serveAssignmentHTTPS(t, svc, auth)
	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, body, key, fixtureToken)
	}
	privateA, privateB := serveAssignmentControllers(t, svc, auth)
	a := ioriv1.NewInternalControllerServiceClient(privateA)
	b := ioriv1.NewInternalControllerServiceClient(privateB)
	desired := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	getTarget := func(client ioriv1.InternalControllerServiceClient, bearer string) *ioriv1.ControllerTarget {
		t.Helper()
		target, err := client.GetTarget(barrierActor(ctx, bearer, ""), desired)
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	readStatus := func(path, state, result string) *ioriv1.RevisionStatus {
		t.Helper()
		view := new(ioriv1.RevisionStatus)
		request(http.MethodGet, path, "", "").decode(t, view)
		if view.GetState() != state || view.GetResult() != result {
			t.Fatalf("wanted %s/%s, got %v", state, result, view)
		}
		return view
	}
	saveRoute := func(id string, port int, revision int64) {
		t.Helper()
		env := new(ioriv1.EnvironmentView)
		request(http.MethodGet, environmentPath, "", "").decode(t, env)
		op := new(operation.Operation)
		request(http.MethodPost, environmentPath+":replaceSpec", replaceBody(routeWebSpec(port, id, "v1"), env.GetWritePrecondition()),
			fmt.Sprintf("w5-replace-spec-%d", revision)).decode(t, op)
		assertReceipt(t, op, "saved", revision)
	}
	assign := func(bearer string, expected int64) {
		t.Helper()
		body := fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"%d"}`, bearer, expected)
		request(http.MethodPost, assignPath, body, fmt.Sprintf("w5-assign-target-%d", expected+1)).decode(t, new(operation.Operation))
	}
	activate := func(client ioriv1.InternalControllerServiceClient, bearer string) *ioriv1.ControllerTarget {
		t.Helper()
		target := getTarget(client, bearer)
		op, err := client.ReportAssignmentBarrier(barrierActor(ctx, bearer, fmt.Sprintf("w5-activate-generation-%d", target.GetTarget().GetGeneration())),
			fences.report(t, target, target.GetCurrent().GetRevision(), time.Minute))
		checkBarrierReceipt(t, op, err, target.GetTarget().GetGeneration())
		return getTarget(client, bearer)
	}
	submit := func(client ioriv1.InternalControllerServiceClient, bearer, key string, report *ioriv1.StatusReport) (*operation.Operation, error) {
		return client.ReportStatus(barrierActor(ctx, bearer, key), &ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: report})
	}
	checkReceipt := func(op *operation.Operation, err error, expected string, generation, revision, sequence int64) {
		t.Helper()
		body := new(ioriv1.StatusReceipt)
		if err != nil || !op.GetDone() || op.GetResponse().UnmarshalTo(body) != nil ||
			body.GetResult() != expected || body.GetAssignmentGeneration() != generation ||
			body.GetSpecRevision() != revision || body.GetSequence() != sequence {
			t.Fatalf("wrong status receipt for g%d/r%d/s%d: %v (%v)", generation, revision, sequence, op, err)
		}
	}
	revokeDuringConfirmation := func(t *testing.T, denied *atomic.Bool, report func() error) {
		t.Helper()
		plan := newAssignmentGate(t, &auth.planCheck)
		result := make(chan error, 1)
		go func() { result <- report() }()
		plan.waitForCall(t)
		confirmation := newAssignmentGate(t, &auth.confirmationCheck)
		close(plan.release)
		confirmation.waitForCall(t)
		denied.Store(true)
		defer denied.Store(false)
		close(confirmation.release)
		checkBarrierFailure(t, <-result, codes.NotFound, "TARGET_NOT_FOUND")
	}

	for _, query := range []string{"?revision=0", "?revision=01", "?revision=1&revision=1", "?pageSize=1"} {
		result := request(http.MethodGet, statusPath+query, "", "")
		if result.status != http.StatusBadRequest {
			t.Fatalf("invalid status query %q returned %d: %s", query, result.status, result.body)
		}
	}
	absent := readStatus(statusPath, "spec_absent", "wait")
	wire := request(http.MethodGet, statusPath, "", "")
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(wire.body, &payload); err != nil || absent.Revision == nil || absent.DesiredRevision == nil ||
		string(payload["revision"]) != `"0"` || string(payload["desiredRevision"]) != `"0"` ||
		string(payload["diagnostics"]) != "[]" || payload["lastObservation"] != nil {
		t.Fatalf("invalid wire projection without a spec: %s (%v)", wire.body, err)
	}
	saveRoute(fixtureRouteA, 8080, 1)
	readStatus(statusPath, "unassigned", "wait")
	request(http.MethodGet, statusPath+"?revision=99", "", "").fail(t, http.StatusNotFound, codes.NotFound, "REVISION_NOT_FOUND")
	assign(controllerA, 0)
	readStatus(statusPath, "handoff", "wait")
	var observed time.Time
	nextTime := func() time.Time {
		now := time.Now().UTC().Truncate(time.Millisecond)
		if !now.After(observed) {
			now = observed.Add(time.Millisecond)
		}
		observed = now
		return observed
	}
	_, early := statusSnapshot(t, getTarget(a, controllerA), 1, nextTime())
	_, err = submit(a, controllerA, "w5-report-before-barrier", early)
	checkBarrierFailure(t, err, codes.FailedPrecondition, "BARRIER_REQUIRED")
	if owners.calls.Load() != 0 {
		t.Fatal("pending assignment reached the owner read")
	}
	for _, revocation := range []struct {
		name string
		deny *atomic.Bool
	}{
		{"barrier_permission", &auth.denyBarrier},
		{"barrier_project", &auth.denyProject},
	} {
		if !t.Run(revocation.name+"_revoked_during_confirmation", func(t *testing.T) {
			target := getTarget(a, controllerA)
			barrier := fences.report(t, target, target.GetCurrent().GetRevision(), time.Minute)
			revokeDuringConfirmation(t, revocation.deny, func() error {
				_, err := a.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "w5-activate-generation-1"), barrier)
				return err
			})
			var activations, receipts int
			err := admin.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM iori.assignment_activations),
			(SELECT count(*) FROM iori.operation_receipts WHERE rpc = $1)`, store.ReportAssignmentBarrierRPC).Scan(&activations, &receipts)
			if err != nil || activations != 0 || receipts != 0 {
				t.Fatalf("revoked barrier left %d activations and %d receipts (%v)", activations, receipts, err)
			}
		}) {
			return
		}
	}
	firstTarget := activate(a, controllerA)
	wait := readStatus(statusPath, "waiting_first_report", "wait")
	if due, start := wait.GetFirstObservationDueAt(), wait.GetFirstObservationStartedAt(); due == nil || start == nil ||
		due.AsTime().Sub(start.AsTime()) != 120*time.Second {
		t.Fatalf("invalid first observation window: %v", wait)
	}
	firstOwner, initial := statusSnapshot(t, firstTarget, 1, nextTime())
	owners.expected.Store(firstOwner)
	wrong := proto.CloneOf(initial)
	wrong.Components[0].Route.Endpoint = "https://other.example.test/"
	_, err = submit(a, controllerA, "w5-report-first-ready", wrong)
	checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
	for _, revocation := range []struct {
		name string
		deny *atomic.Bool
	}{
		{"status_permission", &auth.denyStatus},
		{"status_project", &auth.denyProject},
	} {
		if !t.Run(revocation.name+"_revoked_during_confirmation", func(t *testing.T) {
			before := owners.calls.Load()
			revokeDuringConfirmation(t, revocation.deny, func() error {
				_, err := submit(a, controllerA, "w5-report-first-ready", initial)
				return err
			})
			var observations, receipts int
			err := admin.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM iori.status_observations),
			(SELECT count(*) FROM iori.operation_receipts WHERE rpc = $1)`, store.ReportStatusRPC).Scan(&observations, &receipts)
			if err != nil || observations != 0 || receipts != 0 || owners.calls.Load() != before+1 {
				t.Fatalf("revoked status left %d observations and %d receipts after %d evidence reads (%v)",
					observations, receipts, owners.calls.Load()-before, err)
			}
		}) {
			return
		}
	}
	var first *operation.Operation
	if !t.Run("concurrent_status_same_key", func(t *testing.T) {
		type result struct {
			op     *operation.Operation
			header metadata.MD
			err    error
		}
		request := &ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: initial}
		caller := barrierActor(t.Context(), controllerA, "w5-report-first-ready")
		before := privateOperationEffects(t, admin)
		responses := make(chan result, 2)
		var gates [2]*assignmentGate
		for i := range gates {
			gate := newAssignmentGate(t, &auth.planCheck)
			gates[i] = gate
			go func() {
				var response result
				response.op, response.err = a.ReportStatus(caller, request, grpc.Header(&response.header))
				responses <- response
			}()
			gate.waitForCall(t)
		}
		if privateOperationEffects(t, admin) != before {
			t.Fatal("a report committed before both attempts reached evidence validation")
		}
		for _, gate := range gates {
			close(gate.release)
		}
		left, right := <-responses, <-responses
		checkReceipt(left.op, left.err, "accepted", 1, 1, 1)
		checkReceipt(right.op, right.err, "accepted", 1, 1, 1)
		leftIDs, rightIDs := left.header.Get("x-request-id"), right.header.Get("x-request-id")
		if !proto.Equal(left.op, right.op) || len(leftIDs) != 1 || len(rightIDs) != 1 ||
			leftIDs[0] == "" || rightIDs[0] == "" || leftIDs[0] == rightIDs[0] {
			t.Fatalf("concurrent attempts did not return one receipt with separate request IDs: %v (%v), %v (%v)",
				left.op, leftIDs, right.op, rightIDs)
		}
		var effects [6]int
		var auditRequestID string
		err := admin.QueryRow(t.Context(), `SELECT
			(SELECT count(*) FROM iori.status_observations), (SELECT count(*) FROM iori.status_route_observations),
			(SELECT count(*) FROM iori.status_receipt_keys), (SELECT count(*) FROM iori.operation_receipts),
			(SELECT count(*) FROM iori.audit_events), (SELECT count(*) FROM iori.operation_ids), request_id
			FROM iori.audit_events WHERE operation_id = $1`, left.op.GetId()).
			Scan(&effects[0], &effects[1], &effects[2], &effects[3], &effects[4], &effects[5], &auditRequestID)
		// The fixture already committed one specification, one assignment, and one barrier.
		if err != nil || effects != [6]int{1, 1, 0, 4, 4, 4} || (auditRequestID != leftIDs[0] && auditRequestID != rightIDs[0]) {
			t.Fatalf("concurrent status writes left effects %v with audit request ID %q (err=%v)", effects, auditRequestID, err)
		}
		first = left.op
	}) {
		return
	}
	ready := readStatus(statusPath, "ready", "ready")
	if ready.GetLastVerified().GetReportOperationId() != first.GetId() ||
		ready.GetLastObservation().GetComponents()[0].GetVerifiedEndpoint() != firstOwner.route.Endpoint {
		t.Fatalf("wrong first ready projection: %v", ready)
	}
	if !t.Run("status_replay_alias_permission_revoked_during_confirmation", func(t *testing.T) {
		const key = "w5-replay-after-revocation"
		before := owners.calls.Load()
		confirmation := newAssignmentGate(t, &auth.confirmationCheck)
		result := make(chan error, 1)
		go func() {
			_, err := submit(a, controllerA, key, initial)
			result <- err
		}()
		confirmation.waitForCall(t)
		auth.denyStatus.Store(true)
		defer auth.denyStatus.Store(false)
		close(confirmation.release)
		checkBarrierFailure(t, <-result, codes.NotFound, "TARGET_NOT_FOUND")
		var bound bool
		err := admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM iori.status_receipt_keys WHERE idempotency_key = $1)`, key).Scan(&bound)
		if err != nil || bound || owners.calls.Load() != before {
			t.Fatalf("revoked replay bound an alias or reached evidence: bound=%v (%v)", bound, err)
		}
	}) {
		return
	}

	saveRoute(fixtureRouteB, 8081, 2)
	readStatus(statusPath, "fence_plan_changed", "wait")
	assign(controllerB, 1)
	readStatus(statusPath, "handoff", "wait")
	secondTarget := activate(b, controllerB)
	if len(secondTarget.GetRouteRetirements()) != 1 {
		t.Fatalf("handoff did not publish the old exact route: %v", secondTarget)
	}
	requirement := secondTarget.GetRouteRetirements()[0]
	readStatus(statusPath, "waiting_first_report", "wait")
	_, err = submit(a, controllerA, "w5-old-controller-retry", initial)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")

	owner, measured := statusSnapshot(t, secondTarget, 1, nextTime())
	owner.addRetirement(measured, requirement, "fixture-retired-still-serving", 0, &firstOwner.instance)
	owners.expected.Store(owner)
	activeRetirement, err := submit(b, controllerB, "w5-retirement-still-serving", measured)
	checkReceipt(activeRetirement, err, "accepted", 2, 2, 1)
	partial := readStatus(statusPath, "partial", "wait")
	if partial.GetPendingRouteRetirements() != 1 || len(partial.GetLatestServingObservations()) != 2 ||
		partial.GetLatestServingObservations()[0].GetRef().GetId() != fixtureRouteA ||
		partial.GetLatestServingObservations()[0].GetActiveDestinationCount() != 1 ||
		partial.GetLatestServingObservations()[0].GetServingRevisions()[0] != 1 ||
		partial.GetLastObservation().GetComponents()[0].VerifiedEndpoint != nil {
		t.Fatalf("old traffic or pending retirement missing from a partial view: %v", partial)
	}

	owner, measured = statusSnapshot(t, secondTarget, 2, nextTime())
	owner.addRetirement(measured, requirement, "fixture-retired-zero-before-current-fence", 1, nil)
	owners.expected.Store(owner)
	zeroOldFence, err := submit(b, controllerB, "w5-zero-under-old-fence", measured)
	checkReceipt(zeroOldFence, err, "accepted", 2, 2, 2)
	partial = readStatus(statusPath, "partial", "wait")
	if partial.GetPendingRouteRetirements() != 1 || partial.GetLatestServingObservations()[0].GetActiveDestinationCount() != 0 ||
		partial.GetLatestServingObservations()[0].GetReportOperationId() != zeroOldFence.GetId() {
		t.Fatalf("a measured zero under an old fence paid the retirement or was lost: %v", partial)
	}

	owner, measured = statusSnapshot(t, secondTarget, 3, nextTime())
	owner.addRetirement(measured, requirement, "fixture-retired-zero-current-fence", 2, nil)
	owners.expected.Store(owner)
	const finalKey = "w5-zero-under-current-fence"
	ops := operation.NewOperationServiceClient(privateB)
	var committedID string
	if !t.Run("status_commit_waits_for_wal_confirmation", func(t *testing.T) {
		gate := newAssignmentGate(t, &auth.planCheck)
		result := make(chan error, 1)
		go func() {
			_, err := submit(b, controllerB, finalKey, measured)
			result <- err
		}()
		gate.waitForCall(t)
		auth.unavailableWAL.Store(true)
		defer auth.unavailableWAL.Store(false)
		close(gate.release)
		assertPrivateOperationUnavailable(t, <-result)
		if err := admin.QueryRow(t.Context(), `SELECT operation_id FROM iori.status_observations
			WHERE environment_id = $1 AND generation = 2 AND revision = 2 AND sequence = 3`, fixtureEnvironment).
			Scan(&committedID); err != nil {
			t.Fatalf("status did not commit before its confirmation failed: %v", err)
		}
		_, err := ops.Get(barrierActor(ctx, controllerB, ""), &operation.GetOperationRequest{OperationId: committedID})
		assertPrivateOperationUnavailable(t, err)
		_, err = ops.Cancel(barrierActor(ctx, controllerB, ""), &operation.CancelOperationRequest{OperationId: committedID})
		assertPrivateOperationUnavailable(t, err)
		_, err = submit(b, controllerB, finalKey, measured)
		assertPrivateOperationUnavailable(t, err)
	}) {
		return
	}
	settled, err := submit(b, controllerB, finalKey, measured)
	checkReceipt(settled, err, "accepted", 2, 2, 3)
	if settled.GetId() != committedID {
		t.Fatalf("recovery returned a different status operation: %q, want %q", settled.GetId(), committedID)
	}
	ready = readStatus(statusPath+"?revision=2", "ready", "ready")
	if ready.GetPendingRouteRetirements() != 0 || len(ready.GetLatestServingObservations()) != 1 ||
		ready.GetLatestServingObservations()[0].GetRef().GetId() != fixtureRouteB ||
		ready.GetLastVerified().GetReportOperationId() != settled.GetId() ||
		len(getTarget(b, controllerB).GetRouteRetirements()) != 0 {
		t.Fatalf("ready did not use the committed retirement settlement: %v", ready)
	}

	id := &operation.GetOperationRequest{OperationId: settled.GetId()}
	cancel := &operation.CancelOperationRequest{OperationId: settled.GetId()}
	t.Run("status_receipt_is_bound_to_current_authority_and_subject", func(t *testing.T) {
		otherOps := operation.NewOperationServiceClient(privateA)
		other := barrierActor(ctx, controllerA, "")
		_, err := otherOps.Get(other, id)
		assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")
		_, err = otherOps.Cancel(other, cancel)
		assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")

		auth.unavailableDecision.Store(true)
		defer auth.unavailableDecision.Store(false)
		owner := barrierActor(ctx, controllerB, "")
		_, err = ops.Get(owner, id)
		assertPrivateOperationUnavailable(t, err)
		_, err = ops.Cancel(owner, cancel)
		assertPrivateOperationUnavailable(t, err)
		_, err = submit(b, controllerB, finalKey, measured)
		assertPrivateOperationUnavailable(t, err)
	})
	t.Run("status_receipt_attribution_and_terminal_operations", func(t *testing.T) {
		var observedAt, receivedAt time.Time
		if err := admin.QueryRow(t.Context(), `SELECT observed_at, received_at FROM iori.status_observations WHERE operation_id = $1`, committedID).
			Scan(&observedAt, &receivedAt); err != nil || !observedAt.Equal(measured.GetObservedAt().AsTime()) ||
			receivedAt.IsZero() || !receivedAt.Equal(receivedAt.Truncate(time.Millisecond)) {
			t.Fatalf("invalid persisted status observation times: observed %v, received %v (%v)", observedAt, receivedAt, err)
		}
		assertPrivateReportReceipt(t, admin, settled, controllerB, finalKey,
			"kacho.cloud.iori.v1.InternalControllerService.ReportStatus",
			"type.googleapis.com/kacho.cloud.iori.v1.StatusReceipt", &ioriv1.StatusReceipt{
				Address: &ioriv1.EnvironmentAddress{AccountId: fixtureAccount, ProjectId: fixtureProject,
					ApplicationId: fixtureApplication, EnvironmentId: fixtureEnvironment},
				CommittedAt: timestamppb.New(receivedAt.Truncate(time.Second)), AssignmentGeneration: 2,
				SpecRevision: 2, Sequence: 3, Result: "accepted",
			})
		assertPrivateTerminalOperation(t, admin, ops, barrierActor(t.Context(), controllerB, ""), settled,
			func() (*operation.Operation, error) { return submit(b, controllerB, finalKey, measured) })
	})
	t.Run("private_receipt_permission_revoked_during_registration", func(t *testing.T) {
		gate := newAssignmentGate(t, &auth.confirmationCheck)
		result := make(chan error, 1)
		go func() {
			_, err := ops.Get(barrierActor(ctx, controllerB, ""), id)
			result <- err
		}()
		gate.waitForCall(t)
		auth.denyStatus.Store(true)
		defer auth.denyStatus.Store(false)
		close(gate.release)
		checkBarrierFailure(t, <-result, codes.NotFound, "TARGET_NOT_FOUND")
	})
	t.Run("project_revocation_blocks_private_receipt_and_replay", func(t *testing.T) {
		auth.denyProject.Store(true)
		defer auth.denyProject.Store(false)
		_, err := ops.Get(barrierActor(ctx, controllerB, ""), id)
		checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
		_, err = submit(b, controllerB, finalKey, measured)
		checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	})
	assertPublicHiddenOperation(t, func(method, path string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, "", "", publicControllerBBearer)
	}, settled.GetId())
	owners.offline.Store(true)
	calls := owners.calls.Load()
	for _, key := range []string{finalKey, "w5-status-replay-alias"} {
		replayed, err := submit(b, controllerB, key, measured)
		if err != nil || !proto.Equal(settled, replayed) {
			t.Fatalf("status replay with key %q lost the receipt: %v (%v)", key, replayed, err)
		}
	}
	if owners.calls.Load() != calls {
		t.Fatal("accepted replay rechecked an owner")
	}
	conflict := proto.CloneOf(measured)
	conflict.Components[0].State = "pending"
	_, err = submit(b, controllerB, finalKey, conflict)
	checkBarrierFailure(t, err, codes.Aborted, "IDEMPOTENCY_CONFLICT")
	_, err = submit(b, controllerB, "w5-conflicting-sequence", conflict)
	checkBarrierFailure(t, err, codes.Aborted, "OBSERVATION_CONFLICT")

	auth.denyStatus.Store(true)
	_, err = submit(b, controllerB, finalKey, measured)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	_, err = ops.Get(barrierActor(ctx, controllerB, ""), id)
	assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")
	_, err = ops.Cancel(barrierActor(ctx, controllerB, ""), cancel)
	assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")
	auth.denyStatus.Store(false)
	owners.offline.Store(false)

	tooEarly := proto.CloneOf(measured)
	tooEarly.Sequence++
	tooEarly.RouteRetirements = nil
	_, err = submit(b, controllerB, "w5-repeated-observed-time", tooEarly)
	checkBarrierFailure(t, err, codes.Aborted, "OBSERVATION_OUT_OF_ORDER")
	saveRoute(fixtureRouteB, 8082, 3)
	readStatus(statusPath+"?revision=2", "superseded", "superseded")
	t.Run("historical_status_credential_revoked_during_registration", func(t *testing.T) {
		gate := newAssignmentGate(t, &auth.confirmationCheck)
		result := make(chan httpResult, 1)
		go func() { result <- request(http.MethodGet, statusPath+"?revision=2", "", "") }()
		gate.waitForCall(t)
		auth.lateIdentityRefusal.Store(true)
		defer auth.lateIdentityRefusal.Store(false)
		close(gate.release)
		(<-result).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
	})
	readStatus(statusPath, "waiting_first_report", "wait")
	replayed, err := submit(b, controllerB, finalKey, measured)
	if err != nil || !proto.Equal(settled, replayed) {
		t.Fatalf("new spec in the same active generation lost the old receipt: %v (%v)", replayed, err)
	}

	thirdOwner, currentReport := statusSnapshot(t, getTarget(b, controllerB), 4, nextTime())
	owners.expected.Store(thirdOwner)
	third, err := submit(b, controllerB, "w5-current-revision-three", currentReport)
	checkReceipt(third, err, "accepted", 2, 3, 4)
	readStatus(statusPath, "ready", "ready")

	oldOwner, historicalReport := statusSnapshot(t, secondTarget, 5, nextTime())
	owners.expected.Store(oldOwner)
	contradiction, err := submit(b, controllerB, "w5-historical-contradiction", historicalReport)
	checkReceipt(contradiction, err, "accepted_history", 2, 2, 5)
	disputed := readStatus(statusPath, "partial", "wait")
	if disputed.GetLastVerified().GetReportOperationId() != third.GetId() ||
		disputed.GetContradictingObservation().GetReportOperationId() != contradiction.GetId() ||
		disputed.GetLatestServingObservations()[0].GetServingRevisions()[0] != 2 {
		t.Fatalf("the later historical route fact did not contradict current ready: %v", disputed)
	}

	recoveryOwner, recovery := statusSnapshot(t, getTarget(b, controllerB), 6, nextTime())
	owners.expected.Store(recoveryOwner)
	recovered, err := submit(b, controllerB, "w5-current-revision-recovery", recovery)
	checkReceipt(recovered, err, "accepted", 2, 3, 6)
	readStatus(statusPath, "ready", "ready")

	emptyOwner, emptyHistorical := statusSnapshot(t, secondTarget, 7, nextTime())
	emptyOwner.route.Destinations, emptyOwner.route.Probe = nil, nil
	claimedRoute := emptyHistorical.Components[0].Route
	claimedRoute.ActiveDestinations, claimedRoute.ProbeHttpStatus, claimedRoute.ProbeVerifiedRevision = nil, nil, nil
	owners.expected.Store(emptyOwner)
	emptyRoute, err := submit(b, controllerB, "w5-historical-authoritative-zero", emptyHistorical)
	checkReceipt(emptyRoute, err, "accepted_history", 2, 2, 7)
	disputed = readStatus(statusPath, "partial", "wait")
	if disputed.GetLastVerified().GetReportOperationId() != recovered.GetId() ||
		disputed.GetContradictingObservation().GetReportOperationId() != emptyRoute.GetId() ||
		disputed.GetLatestServingObservations()[0].GetActiveDestinationCount() != 0 ||
		disputed.GetLastObservation().GetComponents()[0].VerifiedEndpoint != nil {
		t.Fatalf("an authoritative empty current route left a ready result: %v", disputed)
	}
	recoveryOwner, recovery = statusSnapshot(t, getTarget(b, controllerB), 8, nextTime())
	owners.expected.Store(recoveryOwner)
	recovered, err = submit(b, controllerB, "w5-current-recovery-after-zero", recovery)
	checkReceipt(recovered, err, "accepted", 2, 3, 8)
	readStatus(statusPath, "ready", "ready")

	predecessorOwner, predecessorReport := statusSnapshot(t, secondTarget, 9, nextTime())
	predecessor := recoveryOwner.instance
	predecessor.Generation = 1
	predecessor.InstanceID = "fixture-predecessor-pod"
	predecessor.Backend.PodUID = predecessor.InstanceID
	predecessorOwner.route.Destinations[0].Backend = predecessor.Backend
	predecessorOwner.route.Destinations[0].Instance = &predecessor
	predecessorOwner.route.Probe = nil
	active := predecessorReport.Components[0].Route
	active.ActiveDestinations = []*ioriv1.InstanceEvidence{{
		InstanceId: predecessor.InstanceID, Revision: predecessor.Revision, ImageDigest: predecessor.ImageDigest,
		RuntimeImageDigest: predecessor.RuntimeImageDigest, AppliedFingerprint: predecessor.AppliedFingerprint,
	}}
	active.ProbeHttpStatus, active.ProbeVerifiedRevision = nil, nil
	owners.expected.Store(predecessorOwner)
	previousGeneration, err := submit(b, controllerB, "w5-historical-previous-generation-destination", predecessorReport)
	checkReceipt(previousGeneration, err, "accepted_history", 2, 2, 9)
	disputed = readStatus(statusPath, "partial", "wait")
	if disputed.GetLastVerified().GetReportOperationId() != recovered.GetId() ||
		disputed.GetContradictingObservation().GetReportOperationId() != previousGeneration.GetId() ||
		disputed.GetLatestServingObservations()[0].GetServingRevisions()[0] != 3 {
		t.Fatalf("the current revision served from a previous generation left a ready result: %v", disputed)
	}
	recoveryOwner, recovery = statusSnapshot(t, getTarget(b, controllerB), 10, nextTime())
	owners.expected.Store(recoveryOwner)
	recovered, err = submit(b, controllerB, "w5-current-recovery-after-previous-generation", recovery)
	checkReceipt(recovered, err, "accepted", 2, 3, 10)
	readStatus(statusPath, "ready", "ready")

	t.Run("current_route_waits_for_every_serving_pod", func(t *testing.T) {
		check := func(sequence int64, bothObserved bool) *operation.Operation {
			t.Helper()
			owner, report := statusSnapshot(t, getTarget(b, controllerB), sequence, nextTime())
			serving := owner.instance
			serving.InstanceID = "fixture-second-serving-pod"
			serving.Backend.PodUID = serving.InstanceID
			owner.route.Destinations = append(owner.route.Destinations, statusevidence.Destination{
				ID: "fixture-second-destination", Accepting: true, Backend: serving.Backend, Instance: &serving,
			})
			owner.route.Probe.Backend = serving.Backend
			component := report.Components[0]
			claim := proto.CloneOf(component.ReadyInstances[0])
			claim.InstanceId = serving.InstanceID
			component.Route.ActiveDestinations = append(component.Route.ActiveDestinations, claim)
			if bothObserved {
				owner.additionalInstances = []statusevidence.Instance{serving}
				component.ReadyInstances = append(component.ReadyInstances, proto.CloneOf(claim))
			}
			owners.expected.Store(owner)
			op, err := submit(b, controllerB, fmt.Sprintf("w5-verify-every-serving-pod-%d", sequence), report)
			checkReceipt(op, err, "accepted", 2, 3, sequence)
			return op
		}

		incomplete := check(11, false)
		waiting := new(ioriv1.RevisionStatus)
		request(http.MethodGet, statusPath+"?revision=3", "", "").decode(t, waiting)
		if waiting.GetState() != "partial" || waiting.GetResult() != "wait" ||
			len(waiting.GetLastObservation().GetComponents()) != 1 || len(waiting.GetLatestServingObservations()) != 1 {
			t.Fatalf("expected one partial observation of the current route: %v", waiting)
		}
		component := waiting.GetLastObservation().GetComponents()[0]
		traffic := waiting.GetLatestServingObservations()[0]
		if waiting.GetLastObservation().GetReportOperationId() != incomplete.GetId() ||
			waiting.GetLastVerified().GetReportOperationId() != recovered.GetId() ||
			component.GetMatchingReadyReplicas() != 1 || component.VerifiedEndpoint != nil ||
			component.GetRoute().GetState() != "current" || traffic.GetActiveDestinationCount() != 2 ||
			!slices.Equal(traffic.GetServingRevisions(), []int64{3}) ||
			!slices.ContainsFunc(waiting.GetDiagnostics(), func(d *ioriv1.Diagnostic) bool {
				return d.GetCode() == "ROUTE_UNVERIFIED"
			}) {
			t.Fatalf("unjoined serving Pod should be visible without advancing ready: %v", waiting)
		}

		complete := check(12, true)
		verified := new(ioriv1.RevisionStatus)
		request(http.MethodGet, statusPath+"?revision=3", "", "").decode(t, verified)
		if verified.GetState() != "ready" || verified.GetResult() != "ready" || len(verified.GetLastObservation().GetComponents()) != 1 {
			t.Fatalf("expected one verified observation of the current route: %v", verified)
		}
		component = verified.GetLastObservation().GetComponents()[0]
		if verified.GetLastVerified().GetReportOperationId() != complete.GetId() ||
			component.GetMatchingReadyReplicas() != 2 || component.GetVerifiedEndpoint() != "https://catalog.example.test/" {
			t.Fatalf("corroborating both live destinations should restore ready: %v", verified)
		}
	})

	saveRoute(fixtureRouteA, 8080, 4)
	restored := readStatus(statusPath, "waiting_first_report", "wait")
	traffic := restored.GetLatestServingObservations()
	if len(traffic) != 2 || traffic[0].GetRef().GetId() != fixtureRouteA ||
		traffic[0].GetReportOperationId() != settled.GetId() || traffic[0].GetActiveDestinationCount() != 0 {
		t.Fatalf("a reintroduced route lost its latest authoritative zero: %v", restored)
	}

	audit := new(ioriv1.ListAuditEventsResponse)
	request(http.MethodGet, environmentPath+"/auditEvents", "", "").decode(t, audit)
	persisted := 0
	for _, event := range audit.GetAuditEvents() {
		if event.GetAction() == "ReportStatus" {
			persisted++
		}
	}
	if persisted != 13 {
		t.Fatalf("wanted one audit event per accepted status fact, got %d", persisted)
	}
	t.Run("sequence_gap_rejects_late_older_commit", func(t *testing.T) {
		target := getTarget(b, controllerB)
		oldOwner, older := statusSnapshot(t, target, 13, nextTime())
		newOwner, newer := statusSnapshot(t, target, 14, nextTime())
		owners.expected.Store(oldOwner)

		evidenceRead := newAssignmentGate(t, &owners.afterRead)
		defer func() {
			select {
			case <-evidenceRead.release:
			default:
				close(evidenceRead.release)
			}
		}()
		result := make(chan error, 1)
		go func() {
			_, err := submit(b, controllerB, "w5-delayed-evidence-report", older)
			result <- err
		}()
		evidenceRead.waitForCall(t)
		beforeCommit := newAssignmentGate(t, &auth.confirmationCheck)
		defer func() {
			select {
			case <-beforeCommit.release:
			default:
				close(beforeCommit.release)
			}
		}()
		close(evidenceRead.release)
		beforeCommit.waitForCall(t)

		owners.expected.Store(newOwner)
		accepted, err := submit(b, controllerB, "w5-next-sequence-after-gap", newer)
		checkReceipt(accepted, err, store.ResultAccepted, 2, 4, 14)
		close(beforeCommit.release)
		checkBarrierFailure(t, <-result, codes.Aborted, "OBSERVATION_OUT_OF_ORDER")

		view := new(ioriv1.RevisionStatus)
		request(http.MethodGet, statusPath, "", "").decode(t, view)
		if view.GetLastObservation().GetReportOperationId() != accepted.GetId() {
			t.Fatalf("late report displaced the current observation: %v", view)
		}
		var acceptedReports, delayedReports int
		err = admin.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE sequence = 14),
			count(*) FILTER (WHERE sequence = 13) FROM iori.status_observations
			WHERE environment_id = $1 AND generation = 2`, fixtureEnvironment).Scan(&acceptedReports, &delayedReports)
		if err != nil || acceptedReports != 1 || delayedReports != 0 {
			t.Fatalf("gap and delayed report left %d current and %d older observations: %v", acceptedReports, delayedReports, err)
		}
	})
	t.Run("status_replay_rechecks_generation_after_registration", func(t *testing.T) {
		firstConfirmation := newAssignmentGate(t, &auth.confirmationCheck)
		result := make(chan error, 1)
		go func() {
			_, err := submit(b, controllerB, finalKey, measured)
			result <- err
		}()
		firstConfirmation.waitForCall(t)
		lastConfirmation := newAssignmentGate(t, &auth.confirmationCheck)
		close(firstConfirmation.release)
		lastConfirmation.waitForCall(t)
		assign(controllerA, 2)
		close(lastConfirmation.release)
		checkBarrierFailure(t, <-result, codes.NotFound, "TARGET_NOT_FOUND")
	})

	t.Run("workload_retirement_readback_commits_with_ready", func(t *testing.T) {
		auth.retirementFixture.Store(true)
		defer auth.retirementFixture.Store(false)
		obsolete := strings.Replace(webSpec(8081), `"catalog"`, `"obsolete"`, 1)
		withObsolete := strings.TrimSuffix(routeWebSpec(8080, fixtureRouteA, "v1"), `]}`) + "," +
			strings.TrimPrefix(obsolete, `{"schemaVersion":"1","components":[`)
		env := new(ioriv1.EnvironmentView)
		request(http.MethodGet, environmentPath, "", "").decode(t, env)
		declared := new(operation.Operation)
		request(http.MethodPost, environmentPath+":replaceSpec", replaceBody(withObsolete, env.GetWritePrecondition()),
			"w5-declare-obsolete-workload").decode(t, declared)
		assertReceipt(t, declared, "saved", 5)
		saveRoute(fixtureRouteA, 8080, 6)
		target := activate(a, controllerA)
		items := target.GetWorkloadRetirements()
		if len(items) != 1 || items[0].GetComponentId() != "obsolete" || items[0].GetRemovedAtRevision() != 6 ||
			len(target.GetRouteRetirements()) != 1 {
			t.Fatalf("wrong retirement requirements: %v", target)
		}
		pendingOwner, pending := statusSnapshot(t, target, 1, nextTime())
		pendingOwner.addRetirement(pending, target.GetRouteRetirements()[0], "fixture-retired-route-g3", 6, nil)
		owners.expected.Store(pendingOwner)
		accepted, err := submit(a, controllerA, "w5-runtime-ready-workload-removal-open", pending)
		checkReceipt(accepted, err, "accepted", 3, 6, 1)
		waiting := readStatus(statusPath, "partial", "wait")
		if waiting.GetPendingRouteRetirements() != 0 || !slices.ContainsFunc(waiting.GetDiagnostics(), func(d *ioriv1.Diagnostic) bool {
			return d.GetCode() == "WORKLOAD_RETIREMENT_PENDING"
		}) {
			t.Fatalf("expected the remaining workload requirement: %v", waiting)
		}

		owner, report := statusSnapshot(t, getTarget(a, controllerA), 2, nextTime())
		owner.retiredWorkloadID = "fixture-obsolete-placement"
		owner.retiredWorkload = &statusevidence.WorkloadRetirement{
			ComponentID: "obsolete", ComponentKind: "web", RemovedAtRevision: 6,
			InstalledFence: &statusevidence.Fence{Generation: 3, Revision: 6}, CoverageDigest: "sha256:" + strings.Repeat("b", 64),
			Slots: []statusevidence.WorkloadRetirementSlot{{TargetID: "foreign-slot", ClusterID: "test-cluster",
				NamespaceUID: "fixture-namespace-uid", DeploymentUID: "fixture-obsolete-deployment", Disposition: "drained"}},
		}
		report.WorkloadRetirements = []*ioriv1.WorkloadRetirementObservation{{
			ComponentId: "obsolete", RemovedAtRevision: 6, PlacementSnapshotId: owner.retiredWorkloadID,
		}}
		owners.expected.Store(owner)
		const key = "w5-confirm-workload-removal"
		_, err = submit(a, controllerA, key, report)
		checkBarrierFailure(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		readStatus(statusPath, "partial", "wait")
		// Use immutable fixture snapshots across requests.
		confirmed := *owner.retiredWorkload
		confirmed.Slots = slices.Clone(confirmed.Slots)
		confirmed.Slots[0].TargetID = "fixture-owner-a"
		verifiedOwner := *owner
		verifiedOwner.retiredWorkload = &confirmed
		owners.expected.Store(&verifiedOwner)
		settled, err := submit(a, controllerA, key, report)
		checkReceipt(settled, err, "accepted", 3, 6, 2)
		verified := readStatus(statusPath, "ready", "ready")
		if verified.GetLastVerified().GetReportOperationId() != settled.GetId() || len(getTarget(a, controllerA).GetWorkloadRetirements()) != 0 {
			t.Fatalf("expected the same report to settle the requirement and establish readiness: %v", verified)
		}
		owners.offline.Store(true)
		replay, err := submit(a, controllerA, key, report)
		checkReceipt(replay, err, "accepted", 3, 6, 2)
		if !proto.Equal(replay, settled) {
			t.Fatalf("report replay should return the original operation: %v, %v", settled, replay)
		}
	})
}
