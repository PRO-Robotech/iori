// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	fenceAudience  = "fixture-iori-installation"
	fenceKeyID     = "fixture-fence-key"
	fenceMechanism = "fenced_at_owner"
)

type barrierFixture struct {
	verifier *fenceproof.Verifier
	signers  map[string]ed25519.PrivateKey
}

func newBarrierFixture(t *testing.T) barrierFixture {
	t.Helper()
	fixture := barrierFixture{signers: map[string]ed25519.PrivateKey{}}
	var keys []fenceproof.TrustedKey
	for _, target := range []struct{ kind, owner string }{
		{"workloads", "fixture-owner-a"}, {"workloads", "fixture-owner-b"},
		{"routes", fixtureRouteA}, {"routes", fixtureRouteB},
	} {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		fixture.signers[target.owner] = private
		keys = append(keys, fenceproof.TrustedKey{
			Issuer: target.owner, KeyID: fenceKeyID, PublicKey: public,
			Scopes: []fenceproof.Scope{{Kind: target.kind, TargetID: target.owner, Mechanism: fenceMechanism}},
		})
	}
	var err error
	fixture.verifier, err = fenceproof.NewVerifier(fenceAudience, keys)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f barrierFixture) report(t *testing.T, target *ioriv1.ControllerTarget, revision int64, lifetime time.Duration) *ioriv1.ReportAssignmentBarrierRequest {
	t.Helper()
	now := time.Now().UTC()
	observed := now.Truncate(time.Millisecond).Add(time.Millisecond)
	address := target.GetTarget().GetAddress()
	generation := target.GetTarget().GetGeneration()
	barrier := &ioriv1.BarrierRequest{
		AssignmentGeneration: generation, DesiredRevision: proto.Int64(revision),
		ProtectedTargetsDigest: target.GetProtectedTargetsDigest(), ObservedAt: timestamppb.New(observed),
	}
	for _, scope := range target.GetProtectedTargets() {
		issuer := scope.GetTargetId()
		evidenceRef := "read-back-" + issuer
		payload := map[string]any{
			"sv": 1, "iss": issuer, "aud": fenceAudience, "jti": uuid.NewString(),
			"iat": now.Unix(), "exp": now.Add(lifetime).Unix(),
			"address": map[string]string{
				"accountId": address.GetAccountId(), "projectId": address.GetProjectId(),
				"applicationId": address.GetApplicationId(), "environmentId": address.GetEnvironmentId(),
			},
			"assignmentGeneration":   strconv.FormatInt(generation, 10),
			"desiredRevision":        strconv.FormatInt(revision, 10),
			"protectedTargetsDigest": barrier.ProtectedTargetsDigest,
			"target":                 map[string]string{"kind": scope.GetKind(), "targetId": issuer},
			"mechanism":              fenceMechanism, "evidenceRef": evidenceRef, "observedAt": observed.Format(time.RFC3339Nano),
		}
		protected := map[string]string{"alg": "Ed25519", "kid": fenceKeyID, "typ": "iori-fence+jwt"}
		signingInput := fixtureSegment(t, protected) + "." + fixtureSegment(t, payload)
		sig := ed25519.Sign(f.signers[issuer], []byte(signingInput))
		barrier.Proofs = append(barrier.Proofs, &ioriv1.FenceProof{
			Target: scope, Mechanism: fenceMechanism, EvidenceRef: evidenceRef,
			Attestation: signingInput + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	}
	return &ioriv1.ReportAssignmentBarrierRequest{EnvironmentId: address.GetEnvironmentId(), Barrier: barrier}
}

func fixtureSegment(t *testing.T, value any) string {
	t.Helper()
	blob, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(blob)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(canonical)
}

func barrierActor(ctx context.Context, bearer, key string) context.Context {
	return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+bearer, "idempotency-key", key))
}

func checkBarrierReceipt(t *testing.T, op *operation.Operation, err error, generation int64) *ioriv1.BarrierReceipt {
	t.Helper()
	return checkTargetBarrierReceipt(t, op, err, generation, fixtureEnvironment)
}

func checkTargetBarrierReceipt(t *testing.T, op *operation.Operation, err error, generation int64, environmentID string) *ioriv1.BarrierReceipt {
	t.Helper()
	receipt := new(ioriv1.BarrierReceipt)
	if err != nil || !op.GetDone() || op.GetResponse().UnmarshalTo(receipt) != nil ||
		receipt.GetAssignmentGeneration() != generation || receipt.GetResult() != "activated" ||
		receipt.GetAddress().GetEnvironmentId() != environmentID || receipt.GetCommittedAt() == nil {
		t.Fatalf("expected activated assignment %d for %s, got %v (%v)", generation, environmentID, op, err)
	}
	return receipt
}

func checkBarrierFailure(t *testing.T, err error, code codes.Code, reason string) {
	t.Helper()
	s, ok := status.FromError(err)
	if ok && s.Code() == code {
		for _, detail := range s.Details() {
			if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetReason() == reason {
				return
			}
		}
	}
	t.Fatalf("expected %s/%s, got %v", code, reason, err)
}

func testSignedBarriers(t *testing.T, admin *pgxpool.Pool, authority *assignmentAuthorities, fences barrierFixture,
	privateA, privateB *grpc.ClientConn, get func(string) httpResult, post func(string, string, string) httpResult,
	publicOperation func(string, string) httpResult) {
	ctx := t.Context()
	a := ioriv1.NewInternalControllerServiceClient(privateA)
	b := ioriv1.NewInternalControllerServiceClient(privateB)
	ops := operation.NewOperationServiceClient(privateB)
	readTarget := func() *ioriv1.ControllerTarget {
		t.Helper()
		target, err := b.GetTarget(barrierActor(ctx, controllerB, ""), &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment})
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	readAssignment := func() *ioriv1.AssignmentView {
		t.Helper()
		assignment := new(ioriv1.AssignmentView)
		get(assignView).decode(t, assignment)
		return assignment
	}
	transfer := func() {
		t.Helper()
		g := readAssignment().GetLastGeneration()
		body := fmt.Sprintf(`{"controllerSubjectId":"%s","expectedGeneration":"%d"}`, controllerB, g)
		post(assignPath, body, fmt.Sprintf("w4-open-fence-generation-%d", g+1)).decode(t, new(operation.Operation))
	}
	submit := func(key string, r *ioriv1.ReportAssignmentBarrierRequest) (*operation.Operation, error) {
		return b.ReportAssignmentBarrier(barrierActor(ctx, controllerB, key), r)
	}
	transfer()
	pending := readTarget()
	g := pending.GetTarget().GetGeneration()
	if pending.GetTarget().GetMode() != "pending_barrier" || len(pending.GetProtectedTargets()) != 2 {
		t.Fatalf("test requires two pending fence owners: %v", pending)
	}

	valid := fences.report(t, pending, pending.GetCurrent().GetRevision(), time.Minute)
	const key = "w4-submit-complete-barrier"
	partial := proto.CloneOf(valid)
	partial.Barrier.Proofs = partial.Barrier.Proofs[:1]
	_, err := submit(key, partial)
	checkBarrierFailure(t, err, codes.FailedPrecondition, "BARRIER_MISMATCH")
	replanned := proto.CloneOf(pending)
	replanned.ProtectedTargets = replanned.ProtectedTargets[1:]
	replanned.ProtectedTargetsDigest = fmt.Sprintf("sha256:%x",
		sha256.Sum256([]byte(`[{"kind":"workloads","targetId":"fixture-owner-b"}]`)))
	_, err = submit(key, fences.report(t, replanned, pending.GetCurrent().GetRevision(), time.Minute))
	checkBarrierFailure(t, err, codes.FailedPrecondition, "BARRIER_MISMATCH")
	broken := proto.CloneOf(valid)
	broken.Barrier.Proofs[0].Attestation = "bad-proof"
	_, err = submit(key, broken)
	checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
	subMillisecond := proto.CloneOf(partial)
	subMillisecond.Barrier.Proofs = nil
	subMillisecond.Barrier.ObservedAt.Nanos++
	_, err = submit(key, subMillisecond)
	checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
	_, err = a.ReportAssignmentBarrier(barrierActor(ctx, controllerA, key), valid)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	authority.planOutdated.Store(true)
	_, err = submit(key, valid)
	checkBarrierFailure(t, err, codes.FailedPrecondition, "BARRIER_MISMATCH")
	authority.planOutdated.Store(false)
	if view := readAssignment(); view.GetState() != "pending_barrier" || view.GetLastGeneration() != g {
		t.Fatalf("failed evidence changed assignment state: %v", view)
	}

	// Hold the final plan check open, then change the declaration before the
	// barrier acquires the same Environment lock as ReplaceSpec.
	gate := newAssignmentGate(t, &authority.planCheck)
	revisionRace := make(chan error, 1)
	go func() {
		_, err := submit(key, valid)
		revisionRace <- err
	}()
	gate.waitForCall(t)
	view := new(ioriv1.EnvironmentView)
	get(environmentPath).decode(t, view)
	post(environmentPath+":replaceSpec", replaceBody(webSpec(8090), view.GetWritePrecondition()), "w4-change-barrier-base").decode(t, new(operation.Operation))
	close(gate.release)
	checkBarrierFailure(t, <-revisionRace, codes.FailedPrecondition, "BARRIER_MISMATCH")

	current := readTarget()
	if current.GetCurrent().GetRevision() <= valid.GetBarrier().GetDesiredRevision() {
		t.Fatal("the revision race did not change the declaration")
	}
	currentProof := fences.report(t, current, current.GetCurrent().GetRevision(), time.Minute)
	revokeGate := newAssignmentGate(t, &authority.planCheck)
	revoked := make(chan error, 1)
	go func() {
		_, err := submit(key, currentProof)
		revoked <- err
	}()
	revokeGate.waitForCall(t)
	authority.denyBarrier.Store(true)
	close(revokeGate.release)
	checkBarrierFailure(t, <-revoked, codes.NotFound, "TARGET_NOT_FOUND")
	authority.denyBarrier.Store(false)
	if view := readAssignment(); view.GetState() != "pending_barrier" {
		t.Fatalf("revoked report changed assignment state: %v", view)
	}

	valid = fences.report(t, current, current.GetCurrent().GetRevision(), 5*time.Second)
	commitGate := newAssignmentGate(t, &authority.planCheck)
	lost := make(chan error, 1)
	go func() {
		_, err := submit(key, valid)
		lost <- err
	}()
	commitGate.waitForCall(t)
	// Preliminary reads already confirmed WAL. The next confirmation is for
	// the activation transaction after its local commit.
	authority.unavailableWAL.Store(true)
	close(commitGate.release)
	assertPrivateOperationUnavailable(t, <-lost)
	var committedID string
	if err := admin.QueryRow(ctx, `SELECT operation_id FROM iori.assignment_activations
		WHERE environment_id = $1 AND generation = $2`, fixtureEnvironment, g).Scan(&committedID); err != nil {
		t.Fatalf("first reply was lost before the activation committed: %v", err)
	}
	blockedGet := &operation.GetOperationRequest{OperationId: committedID}
	blockedCancel := &operation.CancelOperationRequest{OperationId: committedID}
	_, err = ops.Get(barrierActor(ctx, controllerB, ""), blockedGet)
	assertPrivateOperationUnavailable(t, err)
	_, err = ops.Cancel(barrierActor(ctx, controllerB, ""), blockedCancel)
	assertPrivateOperationUnavailable(t, err)
	_, err = submit(key, valid)
	assertPrivateOperationUnavailable(t, err)
	authority.unavailableWAL.Store(false)

	activated, err := submit(key, valid)
	receipt := checkBarrierReceipt(t, activated, err, g)
	if activated.GetId() != committedID {
		t.Fatal("retry without operation ID created a second activation")
	}
	activationView := readAssignment()
	if activationView.GetState() != "active" || !proto.Equal(activationView.GetActive().GetActivatedAt(), receipt.GetCommittedAt()) {
		t.Fatalf("assignment and receipt have different activation times: %v vs %v", activationView, receipt)
	}
	getRequest := &operation.GetOperationRequest{OperationId: activated.GetId()}
	cancelRequest := &operation.CancelOperationRequest{OperationId: activated.GetId()}
	t.Run("barrier_receipt_is_bound_to_current_authority_and_subject", func(t *testing.T) {
		otherOps := operation.NewOperationServiceClient(privateA)
		other := barrierActor(t.Context(), controllerA, "")
		_, err := otherOps.Get(other, getRequest)
		assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")
		_, err = otherOps.Cancel(other, cancelRequest)
		assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")

		authority.unavailableDecision.Store(true)
		defer authority.unavailableDecision.Store(false)
		owner := barrierActor(t.Context(), controllerB, "")
		_, err = ops.Get(owner, getRequest)
		assertPrivateOperationUnavailable(t, err)
		_, err = ops.Cancel(owner, cancelRequest)
		assertPrivateOperationUnavailable(t, err)
		_, err = submit(key, valid)
		assertPrivateOperationUnavailable(t, err)
	})
	t.Run("barrier_receipt_attribution_and_terminal_operations", func(t *testing.T) {
		var boundary time.Time
		if err := admin.QueryRow(t.Context(), `SELECT activated_boundary FROM iori.assignment_activations WHERE operation_id = $1`, committedID).
			Scan(&boundary); err != nil || boundary.IsZero() || !boundary.Equal(boundary.Truncate(time.Millisecond)) {
			t.Fatalf("activation has no valid millisecond boundary: %v (%v)", boundary, err)
		}
		assertPrivateReportReceipt(t, admin, activated, controllerB, key,
			"kacho.cloud.iori.v1.InternalControllerService.ReportAssignmentBarrier",
			"type.googleapis.com/kacho.cloud.iori.v1.BarrierReceipt", &ioriv1.BarrierReceipt{
				Address: &ioriv1.EnvironmentAddress{AccountId: fixtureAccount, ProjectId: fixtureProject,
					ApplicationId: fixtureApplication, EnvironmentId: fixtureEnvironment},
				CommittedAt: timestamppb.New(boundary.Truncate(time.Second)), AssignmentGeneration: g, Result: "activated",
			})
		assertPrivateTerminalOperation(t, admin, ops, barrierActor(t.Context(), controllerB, ""), activated,
			func() (*operation.Operation, error) { return submit(key, valid) })
	})
	assertPublicHiddenOperation(t, publicOperation, activated.GetId())

	reordered := proto.CloneOf(valid)
	reordered.Barrier.Proofs[0], reordered.Barrier.Proofs[1] = reordered.Barrier.Proofs[1], reordered.Barrier.Proofs[0]
	const alias = "w4-recover-barrier-alias"
	replay, err := submit(alias, reordered)
	checkBarrierReceipt(t, replay, err, g)
	if !proto.Equal(activated, replay) {
		t.Fatal("new key failed to recover the original barrier")
	}
	changed := proto.CloneOf(valid)
	changed.Barrier.Proofs[0].EvidenceRef = "another-read-back"
	_, err = submit(alias, changed)
	checkBarrierFailure(t, err, codes.Aborted, "IDEMPOTENCY_CONFLICT")

	authority.denyBarrier.Store(true)
	_, err = ops.Get(barrierActor(ctx, controllerB, ""), getRequest)
	assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")
	_, err = ops.Cancel(barrierActor(ctx, controllerB, ""), cancelRequest)
	assertPrivateOperationFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND", "target not found", "choose_context")
	_, err = submit(key, valid)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	authority.denyBarrier.Store(false)

	// The same active generation can recover its accepted assertion even
	// after the proof has expired and the desired revision has advanced.
	get(environmentPath).decode(t, view)
	post(environmentPath+":replaceSpec", replaceBody(webSpec(8091), view.GetWritePrecondition()), "w4-update-active-barrier-base").decode(t, new(operation.Operation))
	select {
	case <-time.After(5 * time.Second):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	replay, err = submit(key, valid)
	checkBarrierReceipt(t, replay, err, g)
	if !proto.Equal(activated, replay) {
		t.Fatal("replay after expiration and a spec change changed the activation")
	}
	replay, err = submit("w4-late-recover-barrier-alias", reordered)
	checkBarrierReceipt(t, replay, err, g)
	if !proto.Equal(activated, replay) {
		t.Fatal("late new-key replay changed the activation")
	}
	transfer()
	_, err = ops.Get(barrierActor(ctx, controllerB, ""), getRequest)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	_, err = ops.Cancel(barrierActor(ctx, controllerB, ""), cancelRequest)
	checkBarrierFailure(t, err, codes.NotFound, "TARGET_NOT_FOUND")
	_, err = submit(alias, reordered)
	checkBarrierFailure(t, err, codes.InvalidArgument, "EVIDENCE_INVALID")
	if view := readAssignment(); view.GetState() != "pending_barrier" || view.GetLastGeneration() != g+1 ||
		!proto.Equal(view.GetActive().GetActivatedAt(), receipt.GetCommittedAt()) {
		t.Fatalf("handoff lost the previous activation: %v", view)
	}
	audit := new(ioriv1.ListAuditEventsResponse)
	get(environmentPath+"/auditEvents").decode(t, audit)
	barriers := 0
	for _, event := range audit.GetAuditEvents() {
		if event.GetAction() == "ReportAssignmentBarrier" && event.GetAssignmentGeneration() == g {
			if event.GetOutcome() != "activated" || event.GetOperationId() != activated.GetId() {
				t.Fatalf("wrong audit outcome: %v", event)
			}
			barriers++
		}
	}
	if barriers != 1 {
		t.Fatalf("barrier reports produced %d audit events, expected one", barriers)
	}

	nextTarget := readTarget()
	next := fences.report(t, nextTarget, nextTarget.GetCurrent().GetRevision(), time.Minute)
	type barrierResult struct {
		op  *operation.Operation
		err error
	}
	responses := make(chan barrierResult, 2)
	for range 2 {
		go func() {
			op, err := submit("w4-concurrent-same-barrier", next)
			responses <- barrierResult{op, err}
		}()
	}
	first, second := <-responses, <-responses
	checkBarrierReceipt(t, first.op, first.err, g+1)
	checkBarrierReceipt(t, second.op, second.err, g+1)
	if !proto.Equal(first.op, second.op) {
		t.Fatal("concurrent copies of the same report produced different operations")
	}
}
