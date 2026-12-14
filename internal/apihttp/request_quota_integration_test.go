// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestO06RequestQuotaSurfaces(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestO06RequestQuotaSurfaces$' with isolated PostgreSQL")
	}
	ctx := t.Context()
	const database, runtime = "iori_quota_edge_test", "iori_quota_edge_runtime"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_quota_edge_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_quota_edge_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'quota',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment)

	authorities := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	repo, err := store.New(testPoolInDB(t, socket, runtime, database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc := assignmentService(t, repo, authorities, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	svc, err = svc.WithRouteReferences(new(routeAuthorityFixture))
	if err != nil {
		t.Fatal(err)
	}
	owners := new(statusOwnerFixture)
	svc, err = svc.WithStatusReports(repo, owners)
	if err != nil {
		t.Fatal(err)
	}
	type charge struct {
		subject  string
		address  store.Address
		mutation bool
	}
	var charges []charge
	var mu sync.Mutex
	var exhausted atomic.Bool
	svc, err = svc.WithRequestQuota(func(_ context.Context, subject string, address store.Address, mutation bool) (time.Duration, error) {
		mu.Lock()
		charges = append(charges, charge{subject, address, mutation})
		mu.Unlock()
		if exhausted.Load() {
			return time.Second, nil
		}
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	expectCharges := func(want ...charge) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(charges, want) {
			t.Fatalf("quota calls = %+v, want %+v", charges, want)
		}
		charges = nil
	}
	project := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject}
	publicRead := charge{"user:dl01", project, false}
	publicMutation := charge{"user:dl01", project, true}
	controllerRead := charge{"service_account:" + controllerA, project, false}
	controllerMutation := charge{"service_account:" + controllerA, project, true}

	type effects struct {
		receipts, audits, generations, activations, proofs, barrierAliases int
		observations, routeObservations, statusAliases                     int
	}
	expectEffects := func(want effects) {
		t.Helper()
		var got effects
		err := admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM iori.operation_receipts), (SELECT count(*) FROM iori.audit_events),
			(SELECT count(*) FROM iori.assignment_generations), (SELECT count(*) FROM iori.assignment_activations),
			(SELECT count(*) FROM iori.fence_proofs), (SELECT count(*) FROM iori.barrier_receipt_keys),
			(SELECT count(*) FROM iori.status_observations), (SELECT count(*) FROM iori.status_route_observations),
			(SELECT count(*) FROM iori.status_receipt_keys)`).
			Scan(&got.receipts, &got.audits, &got.generations, &got.activations, &got.proofs, &got.barrierAliases,
				&got.observations, &got.routeObservations, &got.statusAliases)
		if err != nil || got != want {
			t.Fatalf("stored effects = %+v, want %+v (err=%v)", got, want, err)
		}
	}
	public := serveAssignmentHTTPS(t, svc, authorities)
	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, body, key, fixtureToken)
	}
	private, _ := serveAssignmentControllers(t, svc, authorities)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	ops := operation.NewOperationServiceClient(private)

	env := new(ioriv1.EnvironmentView)
	request(http.MethodGet, environmentPath, "", "").decode(t, env)
	request(http.MethodPost, environmentPath+":replaceSpec", replaceBody(routeWebSpec(8080, fixtureRouteA, "v1"), env.GetWritePrecondition()),
		"o06-quota-seed-spec").decode(t, new(operation.Operation))
	expectCharges(publicRead, publicMutation)

	assign := func(subject string, generation int64, key string) httpResult {
		body := fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"%d"}`, subject, generation)
		return request(http.MethodPost, assignPath, body, key)
	}
	exhausted.Store(true)
	checkQuotaHTTP(t, assign(controllerA, 0, "o06-quota-assignment"))
	expectCharges(publicMutation)
	expectEffects(effects{receipts: 1, audits: 1})
	exhausted.Store(false)
	assignment := new(operation.Operation)
	assign(controllerA, 0, "o06-quota-assignment").decode(t, assignment)
	expectCharges(publicMutation)

	publicOpPath := "/operations/" + assignment.GetId()
	exhausted.Store(true)
	checkQuotaHTTP(t, request(http.MethodGet, publicOpPath, "", ""))
	expectCharges(publicRead)
	authorities.denyAssign.Store(true)
	hidden := request(http.MethodGet, publicOpPath, "", "")
	missing := request(http.MethodGet, "/operations/"+ids.NewID("ior"), "", "")
	hiddenStatus := hidden.fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	missingStatus := missing.fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	if hidden.header.Get("Retry-After") != "" || missing.header.Get("Retry-After") != "" {
		t.Fatal("public operation lookup exposed quota timing on a 404")
	}
	checkHiddenQuotaOperation(t, status.FromProto(hiddenStatus).Err(), status.FromProto(missingStatus).Err())
	expectCharges()
	authorities.denyAssign.Store(false)
	exhausted.Store(false)

	privateRead := barrierActor(ctx, controllerA, "")
	readTarget := func() *ioriv1.ControllerTarget {
		t.Helper()
		target, err := controller.GetTarget(privateRead, &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment})
		if err != nil {
			t.Fatal(err)
		}
		expectCharges(controllerRead)
		return target
	}
	target := readTarget()
	report := fences.report(t, target, target.GetCurrent().GetRevision(), time.Minute)
	submit := func(key string) (*operation.Operation, error) {
		return controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, key), report)
	}
	const barrierKey, aliasKey = "o06-quota-original-barrier", "o06-quota-barrier-alias"
	exhausted.Store(true)
	_, err = submit(barrierKey)
	checkQuotaGRPC(t, err)
	expectCharges(controllerMutation)
	expectEffects(effects{receipts: 2, audits: 2, generations: 1})

	exhausted.Store(false)
	barrier, err := submit(barrierKey)
	checkBarrierReceipt(t, barrier, err, 1)
	expectCharges(controllerMutation)
	activated := effects{receipts: 3, audits: 3, generations: 1, activations: 1, proofs: len(report.GetBarrier().GetProofs())}
	expectEffects(activated)

	exhausted.Store(true)
	_, err = submit(aliasKey)
	checkQuotaGRPC(t, err)
	expectCharges(controllerMutation)
	expectEffects(activated)
	_, err = ops.Get(privateRead, &operation.GetOperationRequest{OperationId: barrier.GetId()})
	checkQuotaGRPC(t, err)
	expectCharges(controllerRead)
	authorities.denyBarrier.Store(true)
	_, hiddenErr := ops.Get(privateRead, &operation.GetOperationRequest{OperationId: barrier.GetId()})
	_, missingErr := ops.Get(privateRead, &operation.GetOperationRequest{OperationId: ids.NewID("ior")})
	checkHiddenQuotaOperation(t, hiddenErr, missingErr)
	expectCharges()

	authorities.denyBarrier.Store(false)
	exhausted.Store(false)
	replay, err := submit(aliasKey)
	if err != nil || !proto.Equal(replay, barrier) {
		t.Fatalf("retry of throttled alias did not return the original receipt: %v (%v)", replay, err)
	}
	expectCharges(controllerMutation)
	activated.barrierAliases = 1
	expectEffects(activated)

	snapshot, measured := statusSnapshot(t, readTarget(), 1, time.Now().UTC().Truncate(time.Millisecond))
	owners.expected.Store(snapshot)
	statusReport := &ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: measured}
	submitStatus := func(key string) (*operation.Operation, error) {
		return controller.ReportStatus(barrierActor(ctx, controllerA, key), statusReport)
	}
	const statusKey, statusAlias = "o06-quota-status-report", "o06-quota-status-alias"
	exhausted.Store(true)
	_, err = submitStatus(statusKey)
	checkQuotaGRPC(t, err)
	expectCharges(controllerMutation)
	expectEffects(activated)
	if owners.calls.Load() != 0 {
		t.Fatal("throttled report reached the status evidence authority")
	}

	exhausted.Store(false)
	accepted, err := submitStatus(statusKey)
	statusReceipt := new(ioriv1.StatusReceipt)
	if err != nil || !accepted.GetDone() || accepted.GetResponse().UnmarshalTo(statusReceipt) != nil || statusReceipt.GetResult() != "accepted" {
		t.Fatalf("report throttled earlier did not produce a receipt: %v (%v)", accepted, err)
	}
	expectCharges(controllerMutation)
	activated.receipts++
	activated.audits++
	activated.observations, activated.routeObservations = 1, 1
	expectEffects(activated)
	verifiedCalls := owners.calls.Load()

	exhausted.Store(true)
	_, err = submitStatus(statusAlias)
	checkQuotaGRPC(t, err)
	expectCharges(controllerMutation)
	expectEffects(activated)
	if verifiedCalls == 0 || owners.calls.Load() != verifiedCalls {
		t.Fatal("only the admitted status report should have read owner evidence")
	}

	exhausted.Store(false)
	recovered, err := submitStatus(statusAlias)
	if err != nil || !proto.Equal(recovered, accepted) || owners.calls.Load() != verifiedCalls {
		t.Fatalf("retry of throttled status alias did not recover the receipt: %v (%v)", recovered, err)
	}
	expectCharges(controllerMutation)
	activated.statusAliases = 1
	assign(controllerA, 1, "o06-quota-handoff").decode(t, new(operation.Operation))
	expectCharges(publicMutation)
	if pending := readTarget().GetTarget(); pending.GetGeneration() != 2 || pending.GetMode() != "pending_barrier" {
		t.Fatalf("same controller did not receive the new generation: %v", pending)
	}
	activated.receipts++
	activated.audits++
	activated.generations++
	exhausted.Store(true)
	missingID := ids.NewID("ior")
	_, missingGet := ops.Get(privateRead, &operation.GetOperationRequest{OperationId: missingID})
	_, missingCancel := ops.Cancel(privateRead, &operation.CancelOperationRequest{OperationId: missingID})
	for _, old := range []*operation.Operation{barrier, accepted} {
		_, hiddenGet := ops.Get(privateRead, &operation.GetOperationRequest{OperationId: old.GetId()})
		checkHiddenQuotaOperation(t, hiddenGet, missingGet)
		_, hiddenCancel := ops.Cancel(privateRead, &operation.CancelOperationRequest{OperationId: old.GetId()})
		checkHiddenQuotaOperation(t, hiddenCancel, missingCancel)
	}
	expectCharges()
	expectEffects(activated)
}

func checkHiddenQuotaOperation(t *testing.T, hidden, missing error) {
	t.Helper()
	checkBarrierFailure(t, hidden, codes.NotFound, "TARGET_NOT_FOUND")
	checkBarrierFailure(t, missing, codes.NotFound, "TARGET_NOT_FOUND")
	hiddenStatus, missingStatus := status.Convert(hidden), status.Convert(missing)
	hiddenDetails, missingDetails := hiddenStatus.Details(), missingStatus.Details()
	if hiddenStatus.Message() != missingStatus.Message() || len(hiddenDetails) != 1 || len(missingDetails) != 1 {
		t.Fatalf("hidden operation differs from missing operation: %v (%v) vs %v (%v)", hidden, hiddenDetails, missing, missingDetails)
	}
	hiddenInfo, hiddenOK := hiddenDetails[0].(*errdetails.ErrorInfo)
	missingInfo, missingOK := missingDetails[0].(*errdetails.ErrorInfo)
	if !hiddenOK || !missingOK || !proto.Equal(hiddenInfo, missingInfo) {
		t.Fatalf("hidden operation details differ from missing operation: %v vs %v", hiddenDetails, missingDetails)
	}
}

func checkQuotaHTTP(t *testing.T, response httpResult) {
	t.Helper()
	detail := response.fail(t, http.StatusTooManyRequests, codes.ResourceExhausted, "RATE_LIMITED")
	if response.header.Get("Retry-After") != "1" || len(detail.GetDetails()) != 1 {
		t.Fatalf("HTTP quota response must carry timing in Retry-After: %v, %s", response.header, response.body)
	}
}

func checkQuotaGRPC(t *testing.T, err error) {
	t.Helper()
	checkBarrierFailure(t, err, codes.ResourceExhausted, "RATE_LIMITED")
	for _, detail := range status.Convert(err).Details() {
		if retry, ok := detail.(*errdetails.RetryInfo); ok && retry.GetRetryDelay().AsDuration() == time.Second {
			return
		}
	}
	t.Fatalf("private gRPC quota response missing 1s RetryInfo: %v", err)
}
