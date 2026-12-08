// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func testTrustedBuildTransition(t *testing.T, admin *pgxpool.Pool, authorities *assignmentAuthorities, fences barrierFixture,
	a, b ioriv1.InternalControllerServiceClient, get func(string) httpResult, post func(string, string, string) httpResult,
	body func(string, int64) string, originalSpecBody string, originalReceipt *operation.Operation) {
	t.Helper()
	ctx := t.Context()
	request := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}
	readTarget := func() *ioriv1.ControllerTarget {
		t.Helper()
		target, err := a.GetTarget(barrierActor(ctx, controllerA, ""), request)
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	active := readTarget()
	generation, revision := active.GetTarget().GetGeneration(), active.GetCurrent().GetRevision()
	assertPolicy := func(target *ioriv1.ControllerTarget, mode string, generation int64) {
		t.Helper()
		policy := target.GetTrustedBuildState()
		if policy.GetMode() != mode || policy.GetAssignmentGeneration() != generation ||
			policy.GetGeneration() != 0 || policy.GetPolicyId() != "" || policy.GetPolicyRevision() != "" ||
			policy.GetPolicyDigest() != "" || !slices.Equal(policy.GetRequiredPlatforms(), []string{"linux/amd64"}) {
			t.Fatalf("expected explicit %s base epoch for assignment %d, got %v", mode, generation, policy)
		}
	}
	if active.GetTarget().GetMode() != "active" || generation <= 0 || revision <= 0 {
		t.Fatalf("expected an active assignment and desired revision, got %v", active)
	}
	assertPolicy(active, "base", generation)
	if active.GetTrustedBuildState().GetTransition() != nil {
		t.Fatal("ordinary base assignment exposed an unrelated policy transition")
	}

	gate := newAssignmentGate(t, &authorities.planCheck)
	readResult := make(chan error, 1)
	go func() {
		_, err := a.GetTarget(barrierActor(ctx, controllerA, ""), request)
		readResult <- err
	}()
	gate.waitForCall(t)
	defer func() {
		select {
		case <-gate.release:
		default:
			close(gate.release)
		}
	}()
	const stage = `SELECT iori.stage_trusted_build_transition($1,$2,$3,$4,'','','',0,$5,$6,'trusted-build','p2',$7)`
	digest := "sha256:" + strings.Repeat("c", 64)
	var stagedAt time.Time
	if err := admin.QueryRow(ctx, stage, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment,
		generation, revision, digest).Scan(&stagedAt); err != nil {
		t.Fatal(err)
	}
	close(gate.release)
	checkBarrierFailure(t, <-readResult, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	beforeBinding := readTarget()
	assertPolicy(beforeBinding, "closed", generation)
	if beforeBinding.GetTrustedBuildState().GetTransition() != nil {
		t.Fatal("unbound policy intent appeared before the exact successor was committed")
	}

	other, err := a.GetTarget(barrierActor(ctx, controllerA, ""), &ioriv1.GetTargetRequest{EnvironmentId: secondEnvironment})
	if err != nil {
		t.Fatal(err)
	}
	assertPolicy(other, "base", other.GetTarget().GetGeneration())
	if other.GetTrustedBuildState().GetTransition() != nil {
		t.Fatal("another Environment received the bound intent")
	}

	environment := new(ioriv1.EnvironmentView)
	get(environmentPath).decode(t, environment)
	post(environmentPath+":replaceSpec", replaceBody(webSpec(8092), environment.GetWritePrecondition()), "d4-frozen-replace").
		fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	replayed := new(operation.Operation)
	post(environmentPath+":replaceSpec", originalSpecBody, "w4-spec-at-generation-one").decode(t, replayed)
	if !proto.Equal(replayed, originalReceipt) {
		t.Fatal("staging changed the original ReplaceSpec receipt")
	}

	post(assignPath, body(controllerB, generation), "d4-reject-controller-transfer").
		fail(t, http.StatusConflict, codes.Aborted, "ASSIGNMENT_CONFLICT")
	const successorKey = "d4-transition-successor"
	authorities.planDown.Store(true)
	post(assignPath, body(controllerA, generation), successorKey).
		fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	authorities.planDown.Store(false)
	assignment, sameAssignment := new(operation.Operation), new(operation.Operation)
	post(assignPath, body(controllerA, generation), successorKey).decode(t, assignment)
	post(assignPath, body(controllerA, generation), successorKey).decode(t, sameAssignment)
	if !proto.Equal(assignment, sameAssignment) {
		t.Fatal("successor replay changed its receipt")
	}
	post(assignPath, body(controllerA, generation+1), "d4-reject-replacement").
		fail(t, http.StatusConflict, codes.Aborted, "ASSIGNMENT_CONFLICT")

	pending := readTarget()
	assertPolicy(pending, "closed", generation+1)
	if pending.GetTarget().GetMode() != "pending_barrier" || pending.GetCurrent().GetRevision() != revision {
		t.Fatalf("expected the exact successor and frozen revision, got %v", pending)
	}
	transition := &ioriv1.TrustedBuildTransition{
		PreviousPolicy:                  &ioriv1.TrustedBuildPolicyEpoch{},
		NextPolicy:                      &ioriv1.TrustedBuildPolicyEpoch{PolicyId: "trusted-build", PolicyRevision: "p2", PolicyDigest: digest, Generation: 1},
		PredecessorAssignmentGeneration: generation, SuccessorAssignmentGeneration: generation + 1,
		Revision: revision, ProtectedTargetsDigest: pending.GetProtectedTargetsDigest(),
		ControllerSubjectId: controllerA, AssignmentOperationId: assignment.GetId(),
	}
	if got := pending.GetTrustedBuildState().GetTransition(); !proto.Equal(got, transition) {
		t.Fatalf("pending barrier does not expose the exact immutable policy intent: %v", got)
	}
	_, err = b.GetTarget(barrierActor(ctx, controllerB, ""), request)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	var boundGeneration int64
	var boundDigest, boundOperation string
	if err := admin.QueryRow(ctx, `SELECT successor_generation, targets_digest, assignment_operation_id
		FROM iori.trusted_build_transitions WHERE environment_id = $1`, fixtureEnvironment).
		Scan(&boundGeneration, &boundDigest, &boundOperation); err != nil ||
		boundGeneration != generation+1 || boundDigest != pending.GetProtectedTargetsDigest() || boundOperation != assignment.GetId() {
		t.Fatalf("transition does not bind the exact assignment receipt and inventory: %d %q %q (%v)", boundGeneration, boundDigest, boundOperation, err)
	}

	footprint := func() [4]int {
		t.Helper()
		var counts [4]int
		err := admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM iori.assignment_activations WHERE environment_id = $1),
			(SELECT count(*) FROM iori.fence_proofs WHERE environment_id = $1),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id = $1 AND rpc = $2),
			(SELECT count(*) FROM iori.audit_events WHERE environment_id = $1)`, fixtureEnvironment, store.ReportAssignmentBarrierRPC).
			Scan(&counts[0], &counts[1], &counts[2], &counts[3])
		if err != nil {
			t.Fatal(err)
		}
		return counts
	}
	before := footprint()
	proof := fences.report(t, pending, revision, time.Minute)
	for range 2 {
		_, err = a.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "d4-old-fence-format"), proof)
		checkBarrierFailure(t, err, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	}
	if after := footprint(); before != after {
		t.Fatalf("legacy proof left activation, JTI, receipt or audit rows: %v → %v", before, after)
	}
	afterLegacyProof := readTarget()
	assertPolicy(afterLegacyProof, "closed", generation+1)
	if !proto.Equal(afterLegacyProof.GetTrustedBuildState().GetTransition(), transition) {
		t.Fatal("a refused barrier changed the immutable policy intent")
	}
}
