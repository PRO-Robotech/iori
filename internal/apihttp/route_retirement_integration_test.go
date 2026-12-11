// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	fixtureRouteA = "fixture-route-a"
	fixtureRouteB = "fixture-route-b"
)

type routeAuthorityFixture struct {
	unavailable, differentEnvironment, denyOldRoute atomic.Bool
	revokedCredential, insecureProtocol             atomic.Bool
	revocationGate                                  atomic.Pointer[assignmentGate]
	last                                            atomic.Pointer[service.RouteQuery]
	calls                                           atomic.Int64
}

func (r *routeAuthorityFixture) CheckRoutes(ctx context.Context, actor access.Actor, queries []service.RouteQuery) ([]service.RouteResult, error) {
	results := make([]service.RouteResult, 0, len(queries))
	for _, query := range queries {
		result, err := r.checkRoute(ctx, actor, query)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}

func (r *routeAuthorityFixture) checkRoute(ctx context.Context, actor access.Actor, query service.RouteQuery) (service.RouteResult, error) {
	if actor.SubjectID != "user:dl01" || actor.ClientID != "dl01" || query.ComponentID != "catalog" ||
		query.Address != (store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}) {
		return service.RouteResult{}, access.ErrUnavailable
	}
	r.last.Store(&query)
	r.calls.Add(1)
	if gate := r.revocationGate.Swap(nil); gate != nil {
		if err := gate.block(ctx); err != nil {
			return service.RouteResult{}, err
		}
		return service.RouteResult{}, access.ErrUnauthenticated
	}
	if r.unavailable.Load() {
		return service.RouteResult{}, access.ErrUnavailable
	}
	if r.revokedCredential.Load() {
		return service.RouteResult{}, access.ErrUnauthenticated
	}
	if query.RouteID == fixtureRouteA && r.denyOldRoute.Load() {
		return service.RouteResult{Query: query}, nil
	}
	result := service.RouteResult{Query: query, Available: true, HTTPS: !r.insecureProtocol.Load(), WebCompatible: true}
	if r.differentEnvironment.Load() {
		result.Query.Address.EnvironmentID = secondEnvironment
	}
	return result, nil
}

func routeWebSpec(port int, ref, version string) string {
	return strings.TrimSuffix(webSpec(port), "}]}") + fmt.Sprintf(`,"route":{"id":%q,"version":%q}}]}`, ref, version)
}

func testRouteRetirements(t *testing.T, admin *pgxpool.Pool, repo *store.Store, authorities *assignmentAuthorities, fences barrierFixture,
	legacyBody string, legacyReceipt *operation.Operation) {
	t.Helper()
	ctx := t.Context()
	routes := new(routeAuthorityFixture)
	serviceV2 := assignmentService(t, repo, authorities, fences, service.SpecRules{CurrentVersion: spec.Version2, Normalize: spec.NormalizeV1})
	serviceV2, err := serviceV2.WithRouteReferences(routes)
	if err != nil {
		t.Fatal(err)
	}
	public := serveAssignmentHTTPS(t, serviceV2, authorities)
	request := func(method, path, body, key string) httpResult {
		return callHTTP(ctx, public.Client(), public.URL, method, path, body, key, fixtureToken)
	}
	readEnvironment := func() *ioriv1.EnvironmentView {
		t.Helper()
		view := new(ioriv1.EnvironmentView)
		request(http.MethodGet, environmentPath, "", "").decode(t, view)
		return view
	}
	postSpec := func(body, key string) httpResult {
		return request(http.MethodPost, environmentPath+":replaceSpec", body, key)
	}
	save := func(specification, key, result string, revision int64) (*operation.Operation, string) {
		t.Helper()
		body := replaceBody(specification, readEnvironment().GetWritePrecondition())
		op := new(operation.Operation)
		postSpec(body, key).decode(t, op)
		assertReceipt(t, op, result, revision)
		return op, body
	}
	validate := func(specification string) httpResult {
		return request(http.MethodPost, environmentPath+":validateSpec", specification, "")
	}

	aV1 := routeWebSpec(8080, fixtureRouteA, "v1")
	bV1 := routeWebSpec(8080, fixtureRouteB, "v1")
	aV2 := routeWebSpec(8080, fixtureRouteA, "v2")
	base := readEnvironment().GetCurrent().GetRevision()
	routes.unavailable.Store(true)
	validate(aV1).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	const firstKey = "w4-first-web-route"
	firstBody := replaceBody(aV1, readEnvironment().GetWritePrecondition())
	postSpec(firstBody, firstKey).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	if readEnvironment().GetCurrent().GetRevision() != base {
		t.Fatal("a route authority outage changed the declaration")
	}

	beforeReplay := routes.calls.Load()
	authorities.unavailableManifest.Store(true)
	replay := new(operation.Operation)
	postSpec(legacyBody, "w4-spec-at-generation-one").decode(t, replay)
	authorities.unavailableManifest.Store(false)
	routes.unavailable.Store(false)
	if !proto.Equal(legacyReceipt, replay) || routes.calls.Load() != beforeReplay {
		t.Fatal("the newer rules changed a previously accepted v1 replay")
	}

	routes.denyOldRoute.Store(true)
	validate(aV1).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET")
	postSpec(firstBody, firstKey).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET")
	routes.denyOldRoute.Store(false)
	routes.revokedCredential.Store(true)
	validate(aV1).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
	postSpec(firstBody, firstKey).fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
	routes.revokedCredential.Store(false)
	routes.insecureProtocol.Store(true)
	validate(aV1).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET")
	postSpec(firstBody, firstKey).fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET")
	routes.insecureProtocol.Store(false)
	routes.differentEnvironment.Store(true)
	validate(aV1).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	postSpec(firstBody, firstKey).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	routes.differentEnvironment.Store(false)
	validated := new(ioriv1.ValidateSpecReply)
	validate(aV1).decode(t, validated)
	if !validated.GetValid() || validated.GetNormalizationVersion() != spec.Version2 ||
		validated.GetSpec().GetComponents()[0].GetRoute().GetVersion() != "v1" {
		t.Fatalf("validated route was lost: %v", validated)
	}
	first := new(operation.Operation)
	postSpec(firstBody, firstKey).decode(t, first)
	assertReceipt(t, first, "saved", base+1)

	privateA, privateB := serveAssignmentControllers(t, serviceV2, authorities)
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
	openAssignment := func(subject, key string) {
		t.Helper()
		assignment := new(ioriv1.AssignmentView)
		request(http.MethodGet, assignView, "", "").decode(t, assignment)
		body := fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"%d"}`, subject, assignment.GetLastGeneration())
		request(http.MethodPost, assignPath, body, key).decode(t, new(operation.Operation))
	}
	activate := func(client ioriv1.InternalControllerServiceClient, bearer, key string, target *ioriv1.ControllerTarget) {
		t.Helper()
		op, err := client.ReportAssignmentBarrier(barrierActor(ctx, bearer, key), fences.report(t, target, target.GetCurrent().GetRevision(), time.Minute))
		checkBarrierReceipt(t, op, err, target.GetTarget().GetGeneration())
	}
	requireOwners := func(target *ioriv1.ControllerTarget, ids ...string) {
		t.Helper()
		owners := make(map[string]bool)
		for _, effect := range target.GetProtectedTargets() {
			if effect.GetKind() == "routes" {
				owners[effect.GetTargetId()] = true
			}
		}
		for _, id := range ids {
			if !owners[id] {
				t.Fatalf("plan lost protected route %q: %v", id, target)
			}
		}
		if len(owners) != len(ids) {
			t.Fatalf("unexpected protected route set: %v", owners)
		}
	}
	requireRetirements := func(target *ioriv1.ControllerTarget, expected ...*ioriv1.RouteRetirement) {
		t.Helper()
		if len(target.GetRouteRetirements()) != len(expected) {
			t.Fatalf("wrong open retirements: %v, expected %v", target.GetRouteRetirements(), expected)
		}
		for index, retirement := range target.GetRouteRetirements() {
			if !proto.Equal(retirement, expected[index]) {
				t.Fatalf("wrong episode at index %d: %v, expected %v", index, retirement, expected[index])
			}
		}
	}
	retirement := func(id, version string, removedAt int64) *ioriv1.RouteRetirement {
		return &ioriv1.RouteRetirement{Ref: &ioriv1.ExternalRef{Id: id, Version: version}, RemovedAtRevision: removedAt}
	}

	bTarget := getTarget(b, controllerB)
	if bTarget.GetPlanState() != "outdated" {
		t.Fatalf("a new route owner did not invalidate the previous plan: %v", bTarget)
	}
	openAssignment(controllerB, "w4-protect-first-route")
	bPending := getTarget(b, controllerB)
	requireOwners(bPending, fixtureRouteA)
	requireRetirements(bPending)
	activate(b, controllerB, "w4-activate-first-route", bPending)

	routes.denyOldRoute.Store(true)
	beforeRemoval := routes.calls.Load()
	removedA, removedABody := save(bV1, "w4-retire-first-route", "saved", base+2)
	if checked := routes.last.Load(); routes.calls.Load() != beforeRemoval+1 ||
		checked == nil || checked.RouteID != fixtureRouteB || checked.RouteVersion != "v1" {
		t.Fatalf("replacing A with B must query only the proposed exact B version, got %v", checked)
	}
	firstRetirement := retirement(fixtureRouteA, "v1", base+2)
	changed := getTarget(b, controllerB)
	requireRetirements(changed, firstRetirement)
	if changed.GetPlanState() != "outdated" {
		t.Fatalf("the changed plan must cover the newly proposed route: %v", changed)
	}

	save(routeWebSpec(8081, fixtureRouteB, "v1"), "w4-skip-removal-application", "saved", base+3)
	openAssignment(controllerA, "w4-handoff-with-open-retirement")
	pendingA := getTarget(a, controllerA)
	requireOwners(pendingA, fixtureRouteA, fixtureRouteB)
	requireRetirements(pendingA, firstRetirement)
	if pendingA.GetCurrent().GetRevision() != base+3 || pendingA.GetTarget().GetMode() != "pending_barrier" || pendingA.GetPlanState() != "usable" {
		t.Fatalf("handoff lost the new specification or a usable retirement plan: %v", pendingA)
	}
	_, err = b.GetTarget(barrierActor(ctx, controllerB, ""), desired)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	const handoffKey = "w4-accept-handoff-with-retirement"
	incomplete := fences.report(t, pendingA, pendingA.GetCurrent().GetRevision(), time.Minute)
	incomplete.Barrier.Proofs = slices.DeleteFunc(incomplete.Barrier.Proofs, func(proof *ioriv1.FenceProof) bool {
		return proof.GetTarget().GetKind() == "routes" && proof.GetTarget().GetTargetId() == fixtureRouteA
	})
	_, err = a.ReportAssignmentBarrier(barrierActor(ctx, controllerA, handoffKey), incomplete)
	checkBarrierFailure(t, err, codes.FailedPrecondition, "BARRIER_MISMATCH")
	if view := getTarget(a, controllerA); view.GetTarget().GetMode() != "pending_barrier" {
		t.Fatalf("the handoff activated without the prior route owner: %v", view)
	}
	activate(a, controllerA, handoffKey, pendingA)
	active := getTarget(a, controllerA)
	requireOwners(active, fixtureRouteA, fixtureRouteB)
	requireRetirements(active, firstRetirement)
	if active.GetTarget().GetMode() != "active" || active.GetCurrent().GetRevision() != base+3 {
		t.Fatalf("current controller did not receive the active generation: %v", active)
	}

	routes.differentEnvironment.Store(true)
	same := new(operation.Operation)
	postSpec(removedABody, "w4-retire-first-route").decode(t, same)
	routes.differentEnvironment.Store(false)
	if !proto.Equal(removedA, same) {
		t.Fatal("exact historical replay did not recover the original operation")
	}

	routes.denyOldRoute.Store(false)
	save(aV2, "w4-return-another-route-version", "saved", base+4)
	retiredB := retirement(fixtureRouteB, "v1", base+4)
	requireRetirements(getTarget(a, controllerA), firstRetirement, retiredB)
	save(aV1, "w4-return-exact-route-version", "saved", base+5)
	retiredAv2 := retirement(fixtureRouteA, "v2", base+5)
	requireRetirements(getTarget(a, controllerA), retiredAv2, retiredB)
	save(aV1, "w4-already-current-route", "already_current", base+5)
	requireRetirements(getTarget(a, controllerA), retiredAv2, retiredB)

	routes.unavailable.Store(true)
	calls := routes.calls.Load()
	save(webSpec(8080), "w4-remove-returned-route-version", "saved", base+6)
	if routes.calls.Load() != calls {
		t.Fatal("removing the only route queried its unavailable owner")
	}
	requireRetirements(getTarget(a, controllerA), retirement(fixtureRouteA, "v1", base+6), retiredAv2, retiredB)

	neighbor, err := a.GetTarget(barrierActor(ctx, controllerA, ""), &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment})
	if err != nil {
		t.Fatal(err)
	}
	requireRetirements(neighbor)

	// The storage test builds the quota through normal revision transitions.
	// Seed the remaining open rows here to exercise the HTTPS limit with one edit.
	mustExec(t, admin, `INSERT INTO iori.route_retirements
		(account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision)
		SELECT $1,$2,$3,$4,'fixture-limit-' || n,'v1',$5
		FROM generate_series(1,$6::integer) AS n`,
		fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, base+6, store.MaxRouteRetirements-3)

	routes.unavailable.Store(false)
	save(routeWebSpec(8080, fixtureRouteA, "v3"), "w4-route-at-retirement-limit", "saved", base+7)
	counts := func() [3]int {
		t.Helper()
		var result [3]int
		err := admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM iori.spec_revisions WHERE environment_id=$1),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id=$1),
			(SELECT count(*) FROM iori.audit_events WHERE environment_id=$1)`, fixtureEnvironment).
			Scan(&result[0], &result[1], &result[2])
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	beforeLimit := counts()
	view := readEnvironment()
	const quotaKey = "w4-route-retirement-net-limit"
	postSpec(replaceBody(webSpec(8080), view.GetWritePrecondition()), quotaKey).
		fail(t, http.StatusTooManyRequests, codes.ResourceExhausted, "RESOURCE_LIMIT")
	if counts() != beforeLimit || !proto.Equal(view.GetCurrent(), readEnvironment().GetCurrent()) {
		t.Fatal("retirement quota refusal changed revisions, receipts or audit")
	}
	reused := new(operation.Operation)
	postSpec(replaceBody(aV1, view.GetWritePrecondition()), quotaKey).decode(t, reused)
	assertReceipt(t, reused, "saved", base+8)

	beforeRevocation := counts()
	const raceKey = "w4-route-credential-revocation-race"
	raceBody := replaceBody(routeWebSpec(8081, fixtureRouteA, "v1"), readEnvironment().GetWritePrecondition())
	gate := newAssignmentGate(t, &routes.revocationGate)
	raceCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	write := func() httpResult {
		return callHTTP(raceCtx, public.Client(), public.URL, http.MethodPost, environmentPath+":replaceSpec", raceBody, raceKey, fixtureToken)
	}
	waiting := make(chan httpResult, 1)
	go func() { waiting <- write() }()
	select {
	case <-gate.entered:
	case result := <-waiting:
		t.Fatalf("first writer returned before entering D5: %d %s (err=%v)", result.status, result.body, result.err)
	case <-raceCtx.Done():
		t.Fatal("first writer did not reach D5 after its initial receipt miss")
	}
	winner := new(operation.Operation)
	write().decode(t, winner)
	assertReceipt(t, winner, "saved", base+9)
	close(gate.release)
	denied := <-waiting
	denied.fail(t, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED")
	if strings.Contains(string(denied.body), winner.GetId()) {
		t.Fatal("the revoked writer received the winner's operation ID")
	}
	if after := counts(); after != [3]int{beforeRevocation[0] + 1, beforeRevocation[1] + 1, beforeRevocation[2] + 1} {
		t.Fatalf("the race must persist one revision, receipt and audit event: before %v, after %v", beforeRevocation, after)
	}
}
