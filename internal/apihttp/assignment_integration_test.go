// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	controllerA             = "controller-a"
	controllerB             = "controller-b"
	publicAudience          = "fixture-iori-public"
	privateAudience         = "fixture-iori-controller"
	publicControllerBearer  = "public-controller-a"
	publicControllerBBearer = "public-controller-b"
	peerA                   = "spiffe://fixture.iori/controller/a"
	peerB                   = "spiffe://fixture.iori/controller/b"
	assignPath              = environmentPath + ":assignController"
	assignView              = environmentPath + "/controllerAssignment"
)

type assignmentAuthorities struct {
	*testAuthorities
	planner                                                      service.AssignmentPlanAuthority
	controllerPermission                                         func(context.Context, access.Actor, string, string, string) (bool, error)
	installationHomeAccount                                      atomic.Pointer[string]
	installationProjects                                         atomic.Bool
	denyAssign, denyTarget, denyProject, denyBarrier, denyStatus atomic.Bool
	profileDown, planDown, planChanged, planOutdated             atomic.Bool
	targetCheck, planCheck, mutationPlanCheck, confirmationCheck atomic.Pointer[assignmentGate]
	mutationPlanCalls                                            atomic.Int32
}

func (a *assignmentAuthorities) CheckControllerTarget(ctx context.Context, actor access.Actor, controller, project, environment string) (bool, error) {
	if a.controllerPermission == nil {
		return false, access.ErrUnavailable
	}
	return a.controllerPermission(ctx, actor, controller, project, environment)
}

type assignmentCredentials struct {
	*assignmentAuthorities
	audience string
}

func (a assignmentCredentials) Audience() string { return a.audience }

func (a assignmentCredentials) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	switch bearer {
	case publicControllerBearer, publicControllerBBearer:
		if a.audience != publicAudience {
			return access.Actor{}, access.ErrUnauthenticated
		}
		if bearer == publicControllerBearer {
			bearer = controllerA
		} else {
			bearer = controllerB
		}
	case controllerA, controllerB, "rotated-client":
		if a.audience != privateAudience {
			return access.Actor{}, access.ErrUnauthenticated
		}
	}
	return a.assignmentAuthorities.Authenticate(ctx, bearer)
}

type assignmentGate struct {
	entered, release chan struct{}
}

func newAssignmentGate(t *testing.T, slot *atomic.Pointer[assignmentGate]) *assignmentGate {
	t.Helper()
	gate := &assignmentGate{entered: make(chan struct{}), release: make(chan struct{})}
	slot.Store(gate)
	return gate
}

func (g *assignmentGate) waitForCall(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(4 * time.Second):
		t.Fatal("request did not reach the controlled authority")
	}
}

func (g *assignmentGate) block(ctx context.Context) error {
	if g == nil {
		return nil
	}
	close(g.entered)
	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *assignmentAuthorities) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if bearer == fixtureToken && a.lateIdentityRefusal.Load() {
		return access.Actor{}, access.ErrUnauthenticated
	}
	switch bearer {
	case controllerA, controllerB, "rotated-client":
		subject, client := bearer, "client-"+bearer
		if bearer == "rotated-client" {
			subject = controllerA
		}
		return access.Actor{SubjectID: "service_account:" + subject, ClientID: client, AccountID: a.controllerAccount(subject),
			ExpiresAt: time.Now().Add(time.Minute)}, nil
	default:
		return a.testAuthorities.Authenticate(ctx, bearer)
	}
}

func (a *assignmentAuthorities) controllerAccount(subject string) string {
	if home := a.installationHomeAccount.Load(); subject == controllerA && home != nil {
		return *home
	}
	return fixtureAccount
}

func (a *assignmentAuthorities) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor.SubjectID == "user:dl01" && a.lateIdentityRefusal.Load() {
		return false, access.ErrUnauthenticated
	}
	if a.unavailableDecision.Load() {
		return false, access.ErrUnavailable
	}
	controller := actor.SubjectID == "service_account:"+controllerA || actor.SubjectID == "service_account:"+controllerB
	if controller && object == "project:"+fixtureProject && relation == "v_get" {
		return !a.denyProject.Load(), nil
	}
	if object == "iori_environment:"+fixtureEnvironment || object == "iori_environment:"+secondEnvironment {
		switch relation {
		case "v_assigncontroller":
			return actor.SubjectID == "user:dl01" && !a.denyAssign.Load(), nil
		case "v_readassignment", "v_readaudit":
			return actor.SubjectID == "user:dl01", nil
		case "v_readcontrollertarget":
			if err := a.targetCheck.Swap(nil).block(ctx); err != nil {
				return false, err
			}
			return controller && !a.denyTarget.Load(), nil
		case "v_reportassignmentbarrier":
			return controller && !a.denyBarrier.Load(), nil
		case "v_readrevisionstatus":
			return actor.SubjectID == "user:dl01", nil
		case "v_reportstatus":
			return controller && !a.denyStatus.Load(), nil
		}
	}
	return a.testAuthorities.Check(ctx, actor, object, relation)
}

func (a *assignmentAuthorities) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	if err := a.confirmationCheck.Swap(nil).block(ctx); err != nil {
		return false, err
	}
	return a.testAuthorities.Confirmed(ctx, address)
}

func (*assignmentAuthorities) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	if id != fixtureProject {
		return service.ProjectReference{}, false, nil
	}
	return service.ProjectReference{AccountID: fixtureAccount, ProjectID: fixtureProject}, true, nil
}

func (*assignmentAuthorities) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address == (store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication}), nil
}

func (a *assignmentAuthorities) ReadControllerProfile(_ context.Context, peer string) (apigrpc.ControllerProfile, bool, error) {
	if a.profileDown.Load() {
		return apigrpc.ControllerProfile{}, false, access.ErrUnavailable
	}
	var subject string
	switch peer {
	case peerA:
		subject = controllerA
	case peerB:
		subject = controllerB
	default:
		return apigrpc.ControllerProfile{}, false, nil
	}
	return apigrpc.ControllerProfile{PeerURI: peer, AccountID: a.controllerAccount(subject),
		SubjectID: "service_account:" + subject, ClientID: "client-" + subject,
		InstallationProjects: subject == controllerA && a.installationProjects.Load()}, true, nil
}

func (a *assignmentAuthorities) PlanAssignment(ctx context.Context, query service.AssignmentPlanQuery) (service.AssignmentPlan, error) {
	if a.planner != nil {
		return a.planner.PlanAssignment(ctx, query)
	}
	owners := make(map[string]bool)
	if query.Current != nil {
		desired := new(ioriv1.ApplicationSpec)
		if err := protojson.Unmarshal(query.Current.Spec, desired); err != nil {
			return service.AssignmentPlan{}, err
		}
		for _, component := range desired.Components {
			if route := component.GetRoute(); route != nil {
				owners[route.GetId()] = true
			}
		}
	}
	for _, retirement := range query.RouteRetirements {
		owners[retirement.RouteID] = true
	}
	targets, err := a.planTargets(ctx, query.ControllerSubjectID, query.PinnedTargetsDigest, owners)
	if err != nil {
		return service.AssignmentPlan{}, err
	}
	return service.AssignmentPlan{Address: query.Address, ControllerSubjectID: query.ControllerSubjectID,
		Generation: query.Generation, Revision: query.Revision, Targets: targets, Outdated: a.planOutdated.Load()}, nil
}

func (a *assignmentAuthorities) planTargets(ctx context.Context, subject, pinnedTargetsDigest string, owners map[string]bool) ([]store.FenceTarget, error) {
	gate := &a.planCheck
	if pinnedTargetsDigest == "" {
		a.mutationPlanCalls.Add(1)
		gate = &a.mutationPlanCheck
	}
	if err := gate.Swap(nil).block(ctx); err != nil {
		return nil, err
	}
	if a.planDown.Load() {
		return nil, access.ErrUnavailable
	}
	targets := []store.FenceTarget{{Kind: "workloads", TargetID: "fixture-owner-a"}}
	if subject == controllerB || a.planChanged.Load() {
		targets = append(targets, store.FenceTarget{Kind: "workloads", TargetID: "fixture-owner-b"})
	}
	for _, route := range []string{fixtureRouteA, fixtureRouteB} {
		if owners[route] {
			targets = append(targets, store.FenceTarget{Kind: "routes", TargetID: route})
		}
	}
	return targets, nil
}

type gatedAssignmentRepository struct {
	*store.Store
	readGate atomic.Pointer[assignmentGate]
}

func (r *gatedAssignmentRepository) ReadAssignment(ctx context.Context, address store.Address) (store.AssignmentState, error) {
	if err := r.readGate.Swap(nil).block(ctx); err != nil {
		return store.AssignmentState{}, err
	}
	return r.Store.ReadAssignment(ctx, address)
}

func TestW4Assignments(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestW4Assignments$' with isolated PostgreSQL")
	}
	ctx := t.Context()
	const database = "iori_w4_assignment_test"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_assignment_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_assignment_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'assignment',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ($1,$2,$3,$4,'staging',true),($1,$2,$3,$5,'production',true)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, secondEnvironment)
	authorities := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	planner := newAssignmentPlannerFixture(t, authorities)
	authorities.planner = planner.client
	repo, err := store.New(testPoolInDB(t, socket, "iori_assignment_runtime", database), authorities)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	gatedRepo := &gatedAssignmentRepository{Store: repo}
	svc := assignmentService(t, gatedRepo, authorities, fences, service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	public := serveAssignmentHTTPS(t, svc, authorities)
	get := func(path string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, http.MethodGet, path, "", "", fixtureToken)
	}
	post := func(path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, http.MethodPost, path, body, key, fixtureToken)
	}
	privateA, privateB := serveAssignmentControllers(t, svc, authorities)
	a := ioriv1.NewInternalControllerServiceClient(privateA)
	b := ioriv1.NewInternalControllerServiceClient(privateB)
	actor := func(bearer string) context.Context {
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+bearer, "x-subject-id", "forged-operator"))
	}
	desired := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	project := &ioriv1.ListTargetsRequest{ProjectId: fixtureProject}
	checkCode := func(want codes.Code, err error) {
		t.Helper()
		if status.Code(err) != want {
			t.Fatalf("wanted gRPC %s, got %v", want, err)
		}
	}
	checkProjects := func(client ioriv1.InternalControllerServiceClient, bearer string, want ...string) {
		t.Helper()
		response, err := client.ListAssignedProjects(actor(bearer), &ioriv1.ListAssignedProjectsRequest{})
		if err != nil || !slices.Equal(response.GetProjectIds(), want) || response.GetNextPageToken() != "" {
			t.Fatalf("controller %s project discovery: got %v (%v), want %v", bearer, response, err, want)
		}
	}
	readAssignment := func() *ioriv1.AssignmentView {
		t.Helper()
		view := new(ioriv1.AssignmentView)
		get(assignView).decode(t, view)
		return view
	}
	newOperation := func(result httpResult, generation int64) *operation.Operation {
		t.Helper()
		op := new(operation.Operation)
		result.decode(t, op)
		receipt := new(ioriv1.AssignmentReceipt)
		if !op.GetDone() || op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetGeneration() != generation ||
			receipt.GetAddress().GetProjectId() != fixtureProject || receipt.GetResult() != "requested" {
			t.Fatalf("wrong assignment receipt: %v", op)
		}
		return op
	}
	body := func(subject string, base int64) string {
		return fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"%d"}`, subject, base)
	}

	if empty := readAssignment(); empty.GetState() != "not_requested" || empty.LastGeneration == nil || empty.GetLastGeneration() != 0 || empty.Pending != nil || empty.Active != nil {
		t.Fatalf("wrong empty assignment projection: %v", empty)
	}
	checkProjects(a, controllerA)
	_, err = a.ListAssignedProjects(actor(publicControllerBearer), &ioriv1.ListAssignedProjectsRequest{})
	checkCode(codes.Unauthenticated, err)
	_, err = a.GetTarget(actor(controllerA), desired)
	checkCode(codes.NotFound, err)
	for _, bad := range []string{`"0"`, `{"controllerSubjectId":"controller-a","expectedGeneration":0}`, `{"controllerSubjectId":"controller-a","expectedGeneration":"00"}`} {
		post(assignPath, bad, "w4-invalid-wire-shape").fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_BODY")
	}
	post(assignPath, `{"controllerSubjectId":"controller-a","expectedGeneration":"0","expectedSpecRevision":1}`,
		"w4-invalid-revision-type").fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_BODY")
	post(assignPath, `{"controllerSubjectId":"controller-a","expectedGeneration":"0","expectedSpecRevision":"1"}`,
		"w4-missing-required-revision").fail(t, http.StatusConflict, codes.Aborted, "ASSIGNMENT_CONFLICT")
	post(assignPath, body(controllerA, 1), "w4-conflict-initial-generation").fail(t, http.StatusConflict, codes.Aborted, "ASSIGNMENT_CONFLICT")
	authorities.denyAssign.Store(true)
	post(assignPath, body(controllerA, 0), "w4-forbidden-assignment").fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authorities.denyAssign.Store(false)
	if authorities.mutationPlanCalls.Load() != 0 {
		t.Fatal("a rejected assignment reached the planner")
	}

	const firstKey = "w4-first-assignment"
	firstBody := body(controllerA, 0)
	blockedAssignment := func(t *testing.T, slot *atomic.Pointer[assignmentGate], input string) (*assignmentGate, <-chan httpResult) {
		t.Helper()
		gate := newAssignmentGate(t, slot)
		result := make(chan httpResult, 1)
		go func() { result <- post(assignPath, input, firstKey) }()
		gate.waitForCall(t)
		return gate, result
	}
	requireAssignmentWrites := func(t *testing.T, want int) {
		t.Helper()
		var generations, receipts int
		err := admin.QueryRow(t.Context(), `SELECT
			(SELECT count(*) FROM iori.assignment_generations WHERE environment_id = $1),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id = $1 AND rpc = $2)`,
			fixtureEnvironment, store.AssignControllerRPC).Scan(&generations, &receipts)
		if err != nil || generations != want || receipts != want {
			t.Fatalf("wanted %d generations and receipts, got %d generations and %d receipts (%v)", want, generations, receipts, err)
		}
	}
	for _, tc := range []struct {
		name   string
		fault  *atomic.Bool
		status int
		code   codes.Code
		reason string
	}{
		{"late_permission_revocation", &authorities.denyAssign, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION"},
		{"late_credential_revocation", &authorities.lateIdentityRefusal, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED"},
		{"late_registration_removal", &authorities.unconfirmed, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND"},
	} {
		if !t.Run(tc.name, func(t *testing.T) {
			gate, result := blockedAssignment(t, &authorities.mutationPlanCheck, firstBody)
			tc.fault.Store(true)
			defer tc.fault.Store(false)
			close(gate.release)
			(<-result).fail(t, tc.status, tc.code, tc.reason)
			requireAssignmentWrites(t, 0)
		}) {
			return
		}
	}
	if !t.Run("permission_revoked_during_confirmation", func(t *testing.T) {
		plan, result := blockedAssignment(t, &authorities.mutationPlanCheck, firstBody)
		confirmation := newAssignmentGate(t, &authorities.confirmationCheck)
		close(plan.release)
		confirmation.waitForCall(t)
		authorities.denyAssign.Store(true)
		defer authorities.denyAssign.Store(false)
		close(confirmation.release)
		(<-result).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
		requireAssignmentWrites(t, 0)
	}) {
		return
	}
	if !t.Run("credential_revoked_when_planner_fails", func(t *testing.T) {
		plan, result := blockedAssignment(t, &authorities.mutationPlanCheck, firstBody)
		authorities.planDown.Store(true)
		authorities.lateIdentityRefusal.Store(true)
		defer authorities.planDown.Store(false)
		defer authorities.lateIdentityRefusal.Store(false)
		close(plan.release)
		(<-result).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
		requireAssignmentWrites(t, 0)
	}) {
		return
	}

	// Each paused attempt missed the receipt before the winning request commits.
	// One still needs to read the generation and two are waiting for plans.
	readGate, waitingForState := blockedAssignment(t, &gatedRepo.readGate, firstBody)
	planGate, waitingForPlan := blockedAssignment(t, &authorities.mutationPlanCheck, firstBody)
	conflictGate, waitingForConflictingPlan := blockedAssignment(t, &authorities.mutationPlanCheck, body(controllerB, 0))
	first := newOperation(post(assignPath, firstBody, firstKey), 1)
	authorities.denyAssign.Store(true)
	authorities.planDown.Store(true)
	calls := authorities.mutationPlanCalls.Load()
	close(readGate.release)
	close(planGate.release)
	(<-waitingForState).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	(<-waitingForPlan).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authorities.denyAssign.Store(false)
	authorities.lateIdentityRefusal.Store(true)
	close(conflictGate.release)
	(<-waitingForConflictingPlan).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
	authorities.lateIdentityRefusal.Store(false)
	requireAssignmentWrites(t, 1)

	if !t.Run("credential_revoked_during_known_replay", func(t *testing.T) {
		confirmation, result := blockedAssignment(t, &authorities.confirmationCheck, firstBody)
		authorities.lateIdentityRefusal.Store(true)
		defer authorities.lateIdentityRefusal.Store(false)
		close(confirmation.release)
		(<-result).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
		if authorities.mutationPlanCalls.Load() != calls {
			t.Fatal("known receipt replay reached the planner")
		}
		requireAssignmentWrites(t, 1)
	}) {
		return
	}
	recovered := newOperation(post(assignPath, firstBody, firstKey), 1)
	authorities.planDown.Store(false)
	if !proto.Equal(first, recovered) || authorities.mutationPlanCalls.Load() != calls {
		t.Fatal("authorized replay did not recover the identical receipt without calling the planner")
	}

	if pending := readAssignment(); pending.GetState() != "pending_barrier" || pending.GetLastGeneration() != 1 ||
		pending.GetPending().GetControllerSubjectId() != controllerA || pending.GetPending().ActivatedAt != nil || pending.Active != nil || pending.GetPlanState() != "usable" {
		t.Fatalf("wrong pending projection: %v", pending)
	}

	target, err := a.GetTarget(actor(controllerA), desired)
	if err != nil || target.GetTarget().GetMode() != "pending_barrier" || target.GetTarget().GetGeneration() != 1 || target.Current != nil ||
		target.GetPlanState() != "usable" || len(target.ProtectedTargets) != 1 || target.ProtectedTargets[0].GetTargetId() != "fixture-owner-a" {
		t.Fatalf("own mTLS target without a declaration: %v, %v", target, err)
	}
	_, err = b.GetTarget(actor(controllerB), desired)
	checkCode(codes.NotFound, err)
	_, err = a.GetTarget(actor(controllerB), desired)
	checkCode(codes.Unauthenticated, err)
	_, err = a.GetTarget(actor(publicControllerBearer), desired)
	checkCode(codes.Unauthenticated, err)
	_, err = a.GetTarget(actor("rotated-client"), desired)
	checkCode(codes.Unauthenticated, err)
	authorities.profileDown.Store(true)
	_, err = a.GetTarget(actor(controllerA), desired)
	checkCode(codes.Unavailable, err)
	authorities.profileDown.Store(false)
	privateOps := operation.NewOperationServiceClient(privateA)
	_, err = privateOps.Get(actor(controllerA), &operation.GetOperationRequest{OperationId: first.GetId()})
	checkCode(codes.NotFound, err)
	get("/kacho.cloud.iori.v1.InternalControllerService/GetTarget").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")

	view := new(ioriv1.EnvironmentView)
	get(environmentPath).decode(t, view)
	acceptedSpec := new(operation.Operation)
	originalSpecBody := replaceBody(webSpec(8080), view.GetWritePrecondition())
	post(environmentPath+":replaceSpec", originalSpecBody, "w4-spec-at-generation-one").decode(t, acceptedSpec)
	target, err = a.GetTarget(actor(controllerA), desired)
	if err != nil || target.GetCurrent().GetRevision() != 1 || target.GetTarget().GetRevision() != 1 || target.GetTarget().GetMode() != "pending_barrier" {
		t.Fatalf("pending target does not match stored declaration: %v, %v", target, err)
	}
	authorities.planChanged.Store(true)
	target, err = a.GetTarget(actor(controllerA), desired)
	if err != nil || target.GetPlanState() != "outdated" || len(target.GetProtectedTargets()) != 1 || readAssignment().GetPlanState() != "outdated" {
		t.Fatalf("new uncovered area altered the old plan: %v, %v", target, err)
	}
	authorities.planChanged.Store(false)

	activation := fences.report(t, target, 1, time.Minute)
	activated, err := a.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "w4-first-activation"), activation)
	checkBarrierReceipt(t, activated, err, 1)
	if active := readAssignment(); active.GetState() != "active" || active.GetActive().GetGeneration() != 1 || active.Pending != nil {
		t.Fatalf("wrong active projection: %v", active)
	}
	target, err = a.GetTarget(actor(controllerA), desired)
	if err != nil || target.GetTarget().GetMode() != "active" || target.GetTarget().GetGeneration() != 1 || target.GetCurrent().GetRevision() != 1 {
		t.Fatalf("wrong active controller target: %v, %v", target, err)
	}

	results := make(chan httpResult, 2)
	for _, key := range []string{"w4-race-assignment-first", "w4-race-assignment-second"} {
		go func() { results <- post(secondPath+":assignController", body(controllerA, 0), key) }()
	}
	race := []httpResult{<-results, <-results}
	if race[1].status == http.StatusOK {
		race[0], race[1] = race[1], race[0]
	}
	newOperation(race[0], 1)
	race[1].fail(t, http.StatusConflict, codes.Aborted, "ASSIGNMENT_CONFLICT")

	checkProjects(a, controllerA, fixtureProject)
	_, err = b.ListAssignedProjects(actor(controllerB), &ioriv1.ListAssignedProjectsRequest{})
	checkCode(codes.PermissionDenied, err)
	page, err := a.ListTargets(actor(controllerA), &ioriv1.ListTargetsRequest{ProjectId: fixtureProject, PageSize: proto.Int32(1)})
	if err != nil || len(page.GetTargets()) != 1 || page.GetNextPageToken() == "" {
		t.Fatalf("first controller page: %v, %v", page, err)
	}
	next := &ioriv1.ListTargetsRequest{ProjectId: fixtureProject, PageSize: proto.Int32(1), PageToken: page.NextPageToken}
	continued, err := a.ListTargets(actor(controllerA), next)
	if err != nil || len(continued.GetTargets()) != 1 || continued.NextPageToken != nil ||
		page.GetTargets()[0].GetAddress().GetEnvironmentId() == continued.GetTargets()[0].GetAddress().GetEnvironmentId() {
		t.Fatalf("controller page repeated or leaked a cursor: %v, %v", continued, err)
	}
	_, err = b.ListTargets(actor(controllerB), next)
	checkCode(codes.InvalidArgument, err)
	_, err = a.ListAssignedProjects(actor(controllerA), &ioriv1.ListAssignedProjectsRequest{PageToken: page.NextPageToken})
	checkCode(codes.InvalidArgument, err)
	authorities.denyProject.Store(true)
	checkProjects(a, controllerA)
	_, err = a.ListTargets(actor(controllerA), project)
	checkCode(codes.NotFound, err)
	deniedTarget, err := a.GetTarget(actor(controllerA), desired)
	checkCode(codes.NotFound, err)
	if deniedTarget != nil {
		t.Fatal("controller with revoked Project access received a target")
	}
	authorities.denyProject.Store(false)
	authorities.denyTarget.Store(true)
	empty, err := a.ListTargets(actor(controllerA), project)
	if err != nil || len(empty.GetTargets()) != 0 || empty.NextPageToken != nil {
		t.Fatalf("denied target leaked a row or continuation: %v, %v", empty, err)
	}
	_, err = a.GetTarget(actor(controllerA), desired)
	checkCode(codes.NotFound, err)
	authorities.denyTarget.Store(false)

	const transferKey = "w4-transfer-controller"
	transferBody := body(controllerB, 1)
	var rejectedPlan *assignmentPlannerRequest
	if !t.Run("planner_response_binds_assignment_state", func(t *testing.T) {
		planner.wrongDigest.Store(true)
		defer planner.wrongDigest.Store(false)
		post(assignPath, transferBody, transferKey).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		requireAssignmentWrites(t, 1)
		rejectedPlan = planner.lastMutation.Load()
		if rejectedPlan == nil || rejectedPlan.Scope.Address.EnvironmentID != fixtureEnvironment ||
			rejectedPlan.Scope.ControllerSubjectID != controllerB || rejectedPlan.Scope.Generation != "2" ||
			rejectedPlan.Scope.SpecRevision != "1" || rejectedPlan.Scope.PinnedTargetsDigest != "" ||
			rejectedPlan.State.Desired == nil || rejectedPlan.State.Desired.Digest != target.GetCurrent().GetSpecDigest() ||
			len(rejectedPlan.State.Desired.Components) != 1 || rejectedPlan.State.Desired.Components[0].ComponentID != "catalog" ||
			rejectedPlan.State.Desired.Components[0].Kind != "web" || rejectedPlan.State.Latest == nil ||
			rejectedPlan.State.Active == nil || rejectedPlan.State.Active.Generation != rejectedPlan.State.Latest.Generation ||
			rejectedPlan.State.Active.ControllerSubjectID != rejectedPlan.State.Latest.ControllerSubjectID ||
			rejectedPlan.State.Active.TargetsDigest != rejectedPlan.State.Latest.TargetsDigest ||
			!slices.Equal(rejectedPlan.State.Active.Targets, rejectedPlan.State.Latest.Targets) ||
			rejectedPlan.State.Latest.Generation != "1" || rejectedPlan.State.Latest.ControllerSubjectID != controllerA ||
			rejectedPlan.State.Latest.TargetsDigest != target.GetProtectedTargetsDigest() || len(rejectedPlan.State.RouteRetirements) != 0 {
			t.Fatal("planner did not receive the exact proposed generation and protected state")
		}
	}) {
		return
	}
	newOperation(post(assignPath, transferBody, transferKey), 2)
	requireAssignmentWrites(t, 2)
	if retry := planner.lastMutation.Load(); rejectedPlan != nil &&
		(retry == nil || retry.RequestID == rejectedPlan.RequestID || retry.Scope != rejectedPlan.Scope || retry.StateDigest != rejectedPlan.StateDigest) {
		t.Fatal("retry did not request a fresh plan for the same assignment state")
	}
	if view := readAssignment(); view.GetState() != "pending_barrier" || view.GetPending().GetGeneration() != 2 ||
		view.GetActive().GetGeneration() != 1 || view.GetActive().GetControllerSubjectId() != controllerA {
		t.Fatalf("pending transfer did not preserve the last activation as history: %v", view)
	}
	_, err = a.GetTarget(actor(controllerA), desired)
	checkCode(codes.NotFound, err)
	page, err = a.ListTargets(actor(controllerA), project)
	if err != nil || len(page.GetTargets()) != 1 || page.GetTargets()[0].GetAddress().GetEnvironmentId() != secondEnvironment || page.NextPageToken != nil {
		t.Fatalf("superseded target leaked to the old owner: %v, %v", page, err)
	}
	target, err = b.GetTarget(actor(controllerB), desired)
	if err != nil || target.GetTarget().GetGeneration() != 2 || target.GetTarget().GetMode() != "pending_barrier" || len(target.GetProtectedTargets()) != 2 {
		t.Fatalf("new owner did not get the complete pending plan: %v, %v", target, err)
	}
	newOperation(post(assignPath, body(controllerB, 2), "w4-same-controller-new-generation"), 3)
	authorities.planDown.Store(true)
	replay := newOperation(post(assignPath, body(controllerA, 0), firstKey), 1)
	if !proto.Equal(replay, first) {
		t.Fatal("historical replay replaced the original assignment receipt")
	}
	post(assignPath, body(controllerB, 0), firstKey).fail(t, http.StatusConflict, codes.Aborted, "IDEMPOTENCY_CONFLICT")
	post(assignPath, body(controllerB, 3), "w4-plan-dependency-down").fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	authorities.planDown.Store(false)
	publicOperation := func(method, path string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, "", "", fixtureToken)
	}
	assertPublicTerminalOperation(t, publicOperation, first)
	if readAssignment().GetLastGeneration() != 3 {
		t.Fatal("reading or cancelling an operation advanced the assignment")
	}
	authorities.denyAssign.Store(true)
	assertPublicHiddenOperation(t, publicOperation, first.GetId())
	post(assignPath, body(controllerA, 0), firstKey).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	authorities.denyAssign.Store(false)
	audit := new(ioriv1.ListAuditEventsResponse)
	get(environmentPath+"/auditEvents").decode(t, audit)
	var generations []int64
	for _, event := range audit.GetAuditEvents() {
		if event.GetAction() == "AssignController" && event.GetOutcome() == "requested" && event.Revision == nil {
			generations = append(generations, event.GetAssignmentGeneration())
		}
	}
	slices.Sort(generations)
	if !slices.Equal(generations, []int64{1, 2, 3}) {
		t.Fatalf("assignment audit is incomplete or duplicated: %v", audit)
	}

	t.Run("assignment_changes_while_controller_reads", func(t *testing.T) {
		secondAssignment := secondPath + ":assignController"
		gate := newAssignmentGate(t, &authorities.targetCheck)
		type pageResult struct {
			page *ioriv1.ListTargetsResponse
			err  error
		}
		pages := make(chan pageResult, 1)
		list := func() {
			page, err := a.ListTargets(actor(controllerA), project)
			pages <- pageResult{page, err}
		}
		go list()
		gate.waitForCall(t)
		newOperation(post(secondAssignment, body(controllerA, 1), "w4-list-race-same-owner"), 2)
		close(gate.release)
		result := <-pages
		if result.err != nil || len(result.page.GetTargets()) != 1 ||
			result.page.GetTargets()[0].GetGeneration() != 2 || result.page.NextPageToken != nil {
			t.Fatalf("same owner lost the current target during pagination: %v (%v)", result.page, result.err)
		}

		plan := newAssignmentGate(t, &authorities.planCheck)
		results := make(chan error, 1)
		second := &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment}
		go func() {
			_, err := a.GetTarget(actor(controllerA), second)
			results <- err
		}()
		plan.waitForCall(t)
		newOperation(post(secondAssignment, body(controllerA, 2), "w4-get-race-same-owner"), 3)
		close(plan.release)
		checkCode(codes.Unavailable, <-results)
		current, err := a.GetTarget(actor(controllerA), second)
		if err != nil || current.GetTarget().GetGeneration() != 3 {
			t.Fatalf("reread could not see the current plan: %v (%v)", current, err)
		}

		gate = newAssignmentGate(t, &authorities.targetCheck)
		go list()
		gate.waitForCall(t)
		newOperation(post(assignPath, body(controllerA, 3), "w4-list-race-unchecked-target"), 4)
		close(gate.release)
		checkCode(codes.Unavailable, (<-pages).err)
	})

	t.Run("get_target_rechecks_permission_after_planning", func(t *testing.T) {
		gate := newAssignmentGate(t, &authorities.planCheck)
		request := &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment}
		type targetResult struct {
			target *ioriv1.ControllerTarget
			err    error
		}
		results := make(chan targetResult, 1)
		go func() {
			target, err := a.GetTarget(actor(controllerA), request)
			results <- targetResult{target, err}
		}()
		gate.waitForCall(t)
		authorities.denyTarget.Store(true)
		close(gate.release)
		result := <-results
		authorities.denyTarget.Store(false)
		if result.target != nil || status.Code(result.err) != codes.NotFound {
			t.Fatalf("revoked controller received target or wrong status: %v (%v)", result.target, result.err)
		}
		target, err := a.GetTarget(actor(controllerA), request)
		if err != nil || target.GetTarget().GetAddress().GetEnvironmentId() != secondEnvironment {
			t.Fatalf("controller could not reread target after restoring access: %v (%v)", target, err)
		}
	})

	t.Run("signed_fence_transition_and_recovery", func(t *testing.T) {
		sameControllerHTTP := func(method, path string) httpResult {
			return callHTTP(t.Context(), public.Client(), public.URL, method, path, "", "", publicControllerBBearer)
		}
		testSignedBarriers(t, admin, authorities, fences, privateA, privateB, get, post, sameControllerHTTP)
	})
	t.Run("route_retirement_survives_handoff", func(t *testing.T) {
		testRouteRetirements(t, admin, repo, authorities, fences, originalSpecBody, acceptedSpec)
	})
	t.Run("get_target_rechecks_generation_after_registration", func(t *testing.T) {
		request := &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment}
		current, err := a.GetTarget(actor(controllerA), request)
		if err != nil {
			t.Fatal(err)
		}
		generation := current.GetTarget().GetGeneration()
		plan := newAssignmentGate(t, &authorities.planCheck)
		result := make(chan error, 1)
		go func() {
			_, err := a.GetTarget(actor(controllerA), request)
			result <- err
		}()
		plan.waitForCall(t)
		confirmation := newAssignmentGate(t, &authorities.confirmationCheck)
		close(plan.release)
		confirmation.waitForCall(t)
		newOperation(post(secondPath+":assignController", body(controllerA, generation), "w4-generation-during-target-confirmation"), generation+1)
		close(confirmation.release)
		checkCode(codes.Unavailable, <-result)
		current, err = a.GetTarget(actor(controllerA), request)
		if err != nil || current.GetTarget().GetGeneration() != generation+1 {
			t.Fatalf("fresh target after generation change: %v (%v)", current, err)
		}
	})
	t.Run("trusted_build_transition_requires_physical_owner_evidence", func(t *testing.T) {
		mustExec(t, admin, `CREATE ROLE iori_assignment_report_fixture LOGIN
			IN ROLE iori_runtime, iori_barrier_verifier NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
		reportRepo, err := store.NewWithRequestPools(testPoolInDB(t, socket, "iori_assignment_runtime", database),
			testPoolInDB(t, socket, "iori_assignment_runtime", database),
			testPoolInDB(t, socket, "iori_assignment_report_fixture", database), authorities)
		if err != nil {
			t.Fatal(err)
		}
		signers, transitionVerifier := newTrustedTransitionSigners(t)
		configured := assignmentService(t, reportRepo, authorities, fences, service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
		configured, err = configured.WithTrustedBuildTransitionProofs(fenceAudience, transitionVerifier)
		if err != nil {
			t.Fatal(err)
		}
		verifiedA, _ := serveAssignmentControllers(t, configured, authorities)
		testTrustedBuildTransition(t, admin, authorities, fences, signers, a, b, ioriv1.NewInternalControllerServiceClient(verifiedA),
			get, post, body, originalSpecBody, acceptedSpec)
	})

}

type assignmentFixtureRepository interface {
	service.Repository
	service.ReservationRepository
	service.AssignmentRepository
	service.BarrierRepository
	service.AuditRepository
}

func assignmentService(t *testing.T, repo assignmentFixtureRepository, authorities *assignmentAuthorities, fences barrierFixture, rules service.SpecRules) *service.Service {
	t.Helper()
	preconditions, err := service.NewPreconditionKeys("assign", map[string][]byte{"assign": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys("cursor", map[string][]byte{"cursor": bytes.Repeat([]byte{0x72}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authorities, authorities, testManifest{authorities.testAuthorities}, preconditions, rules)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authorities)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAssignments(repo, authorities, cursors)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAssignmentBarriers(repo, fences.verifier)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAudit(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func serveAssignmentHTTPS(t *testing.T, svc *service.Service, authorities *assignmentAuthorities) *httptest.Server {
	t.Helper()
	handler, err := apihttp.New(svc, assignmentCredentials{authorities, publicAudience}, false)
	if err != nil {
		t.Fatal(err)
	}
	public := httptest.NewTLSServer(handler)
	t.Cleanup(public.Close)
	return public
}

func serveAssignmentControllers(t *testing.T, svc *service.Service, authorities *assignmentAuthorities) (*grpc.ClientConn, *grpc.ClientConn) {
	t.Helper()
	return serveAssignmentControllersWithAuthority(t, svc, authorities, assignmentCredentials{authorities, privateAudience})
}

func serveAssignmentControllersWithAuthority(t *testing.T, svc *service.Service, authorities *assignmentAuthorities, private interface {
	access.Authority
	Audience() string
}) (*grpc.ClientConn, *grpc.ClientConn) {
	t.Helper()
	ca := assignmentCertificate(t, 1, nil, "")
	serverTLS := assignmentCertificate(t, 2, &ca, "")
	certA := assignmentCertificate(t, 3, &ca, peerA)
	certB := assignmentCertificate(t, 4, &ca, peerB)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	audiences := apigrpc.ControllerAudiences{Public: publicAudience, Private: privateAudience, DiscoveryPeers: []string{peerA}}
	public := assignmentCredentials{authorities, publicAudience}
	actor, err := public.Authenticate(t.Context(), publicControllerBearer)
	if err != nil || actor.SubjectID != "service_account:"+controllerA {
		t.Fatalf("fixture public credential must authenticate to the same controller identity: %v", err)
	}
	if _, err := apigrpc.NewBoundControllerVerifier(public, authorities, audiences); err == nil {
		t.Fatal("private verifier accepted a public authenticator")
	}
	verifier, err := apigrpc.NewBoundControllerVerifier(private, authorities, audiences)
	if err != nil {
		t.Fatal(err)
	}
	controller := svc.Controller(private)
	server, err := apigrpc.New(serverTLS, roots, verifier, controller, controller.Operations())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && err != grpc.ErrServerStopped {
			t.Error(err)
		}
	})
	client := func(cert tls.Certificate) *grpc.ClientConn {
		t.Helper()
		cc, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		})))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	}
	return client(certA), client(certB)
}

func assignmentCertificate(t *testing.T, serial int64, signer *tls.Certificate, peer string) tls.Certificate {
	t.Helper()
	key, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	issuer, signingKey := &template, secret
	if signer == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		issuer, signingKey = signer.Leaf, signer.PrivateKey.(ed25519.PrivateKey)
		if peer == "" {
			template.DNSNames = []string{"localhost"}
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			uri, err := url.Parse(peer)
			if err != nil {
				t.Fatal(err)
			}
			template.URIs = []*url.URL{uri}
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, issuer, key, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: secret, Leaf: cert}
}
