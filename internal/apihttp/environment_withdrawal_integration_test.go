// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/envwithdrawal"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const withdrawalActor = "user:usr-00000000000000021"

type withdrawalAuthority struct {
	*assignmentAuthorities
	parentDenied atomic.Bool
}

func (a *withdrawalAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if bearer == "withdrawal-other-client" {
		return access.Actor{SubjectID: withdrawalActor, ClientID: "other", Level: 2, ExpiresAt: time.Now().Add(time.Minute)}, nil
	}
	actor, err := a.assignmentAuthorities.Authenticate(ctx, bearer)
	if actor.SubjectID == "user:dl01" {
		actor.SubjectID, actor.Level = withdrawalActor, 2
	}
	return actor, err
}

func (a *withdrawalAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor.SubjectID == withdrawalActor {
		if object == "iori_application:"+fixtureApplication {
			return relation == "v_readapplication" || relation == "v_reserveenvironment" && !a.parentDenied.Load(), nil
		}
		actor.SubjectID = "user:dl01"
	}
	return a.assignmentAuthorities.Check(ctx, actor, object, relation)
}

type withdrawalSuspensionOwner struct {
	statusOwnerFixture
	deny atomic.Bool
}

func (o *withdrawalSuspensionOwner) VerifyCurrentSuspension(_ context.Context, query statusevidence.CurrentSuspension) error {
	if o.deny.Load() || query.Scope.Address.EnvironmentID != fixtureEnvironment || query.ComponentID != "catalog" ||
		query.Scope.AssignmentGeneration != 1 || query.Scope.SpecRevision != 2 || !query.InitialWorkloadPlacement {
		return statusevidence.ErrCurrentWorkloadMismatch
	}
	return nil
}

func TestPreparedEnvironmentWithdrawal(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture")
	}
	ctx := t.Context()
	const database, runtime = "iori_environment_withdrawal_test", "iori_environment_withdrawal_runtime"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_environment_withdrawal_runtime LOGIN IN ROLE iori_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id,project_id,application_id,name,confirmed)
		VALUES ($1,$2,$3,'withdrawal-fixture',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	address := store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment}
	base := &assignmentAuthorities{testAuthorities: new(testAuthorities)}
	auth := &withdrawalAuthority{assignmentAuthorities: base}
	repo, err := store.New(testPoolInDB(t, socket, runtime, database), auth)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("withdrawal-test"))
	_, err = repo.ReserveEnvironment(ctx, store.ReservationRequest{Address: address, EnvironmentName: "staging",
		SubjectID: withdrawalActor, SubjectKind: "user", ClientID: "dl01", Key: uuid.NewString(),
		OperationID: ids.NewID("ior"), RequestID: uuid.NewString(), RequestHash: hash[:], RuleVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	sourceVersion := time.Now().UTC().Truncate(time.Microsecond)
	_, err = repo.ConfirmRegistration(ctx, store.ConfirmationRequest{Address: address, RPC: store.ConfirmEnvironmentRPC,
		SubjectID: withdrawalActor, SubjectKind: "user", ClientID: "dl01", Key: uuid.NewString(),
		OperationID: ids.NewID("ior"), RequestID: uuid.NewString(), RequestHash: hash[:], RuleVersion: 1,
		NativeSourceVersion: sourceVersion}, func(store.Registration, *store.Receipt) (store.ProofBinding, error) {
		return store.ProofBinding{NativeSourceVersion: sourceVersion}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	targets, _, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "fixture-owner-a"}})
	if !ok {
		t.Fatal("invalid workload inventory")
	}
	_, base.planner, err = effectreadback.NewLocalPlacement(ctx, effectreadback.LocalPlacementConfig{
		InstallationID: fenceAudience, Catalogue: targets,
		InitialWorkload: &effectreadback.InitialWorkloadPlacement{
			AccountID: fixtureAccount, ControllerID: controllerA, TargetID: targets[0].TargetID,
			ControllerAvailable: func(context.Context) (bool, error) { return true, nil },
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base.controllerPermission = func(context.Context, access.Actor, string, string, string) (bool, error) { return true, nil }
	preconditions, _ := service.NewPreconditionKeys("delete", map[string][]byte{"delete": bytes.Repeat([]byte{1}, 32)})
	cursors, _ := service.NewCursorKeys("delete", map[string][]byte{"delete": bytes.Repeat([]byte{2}, 32)})
	svc, err := service.New(repo, auth, auth, testManifest{base.testAuthorities}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, auth)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithCatalog(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAssignments(repo, base, cursors)
	if err != nil {
		t.Fatal(err)
	}
	fences := newBarrierFixture(t)
	svc, err = svc.WithAssignmentBarriers(repo, fences.verifier)
	if err != nil {
		t.Fatal(err)
	}
	suspension := new(withdrawalSuspensionOwner)
	svc, err = svc.WithStatusReports(repo, suspension)
	if err != nil {
		t.Fatal(err)
	}
	permitKey, permit, _ := ed25519.GenerateKey(rand.Reader)
	receiptKey, receiptSigner, _ := ed25519.GenerateKey(rand.Reader)
	svc, err = svc.WithEnvironmentWithdrawal(repo, service.EnvironmentWithdrawalConfig{
		Installation: "test-installation", PermitSigningKey: permit, ReceiptVerificationKey: receiptKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	public := serveHTTP(t, svc, auth)
	read := func(path string) httpResult { return public(ctx, http.MethodGet, path, "", "", fixtureToken) }
	post := func(path, body string) httpResult {
		return public(ctx, http.MethodPost, path, body, uuid.NewString(), fixtureToken)
	}

	preparePath := environmentPath + ":prepareDeletion"
	completePath := environmentPath + ":completeDeletion"
	prepareBody := fmt.Sprintf(`{"applicationId":%q,"expectedRevision":"2"}`, fixtureApplication)
	post(assignPath, fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"0"}`, controllerA)).
		decode(t, new(operation.Operation))
	private, _ := serveAssignmentControllers(t, svc, base)
	controller := ioriv1.NewInternalControllerServiceClient(private)
	targetRequest := &ioriv1.GetTargetRequest{EnvironmentId: fixtureEnvironment}

	const worker = `{"schemaVersion":"1","components":[{"componentId":"catalog","kind":"worker","image":"registry.example.com/shop/catalog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replicas":1}]}`
	write := func(body string) string {
		t.Helper()
		env := new(ioriv1.EnvironmentView)
		read(environmentPath).decode(t, env)
		base := env.GetWritePrecondition()
		post(environmentPath+":replaceSpec", replaceBody(body, base)).decode(t, new(operation.Operation))
		return base
	}
	write(worker)
	target, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), targetRequest)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "activate-withdrawal-test"),
		fences.report(t, target, 1, time.Minute))
	checkBarrierReceipt(t, activated, err, 1)
	post(preparePath, strings.Replace(prepareBody, `:"2"`, `:"1"`, 1)).
		fail(t, 409, codes.Aborted, "ENVIRONMENT_SUSPEND_REQUIRED")
	stop := strings.Replace(worker, `"replicas":1`, `"replicas":1,"suspended":true`, 1)
	write(stop)
	observed := time.Now().UTC().Truncate(time.Millisecond)
	report := &ioriv1.StatusReport{AssignmentGeneration: 1, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(observed),
		Components: []*ioriv1.ComponentObservation{{ComponentId: "catalog", Kind: "worker", State: "suspended"}}}
	if op, err := controller.ReportStatus(barrierActor(ctx, controllerA, "suspended-withdrawal-test"),
		&ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: report}); err != nil || !op.GetDone() {
		t.Fatalf("report suspension: %v", err)
	}
	read(statusPath).decode(t, new(ioriv1.RevisionStatus))
	suspension.deny.Store(true)
	post(preparePath, prepareBody).fail(t, 409, codes.Aborted, "ENVIRONMENT_SUSPEND_REQUIRED")
	suspension.deny.Store(false)
	post(preparePath, strings.Replace(prepareBody, `:"2"`, `:"1"`, 1)).
		fail(t, 409, codes.Aborted, "SPEC_CONFLICT")

	const vaultFixture = "ise-00000000000000001"
	mustExec(t, admin, `INSERT INTO iori.vault_items
		(account_id,project_id,application_id,environment_id,kind,item_id,name,source_at,creator_id,creator_kind,creator_client_id,last_version)
		VALUES ($1,$2,$3,$4,'secret',$5,'fixture-only',clock_timestamp(),$6,'user','dl01',1)`,
		fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, vaultFixture, withdrawalActor)
	post(preparePath, prepareBody).fail(t, 409, codes.Aborted, "ENVIRONMENT_HAS_DEPENDENCIES")
	read(environmentPath).decode(t, new(ioriv1.EnvironmentView))
	mustExec(t, admin, `DELETE FROM iori.vault_items WHERE item_id=$1`, vaultFixture)

	prepared := new(ioriv1.EnvironmentDeletionPreparation)
	post(preparePath, prepareBody).decode(t, prepared)
	proof, err := envwithdrawal.Verify(permitKey, envwithdrawal.Intent, prepared.GetWithdrawalPermit(), time.Now())
	if err != nil || proof.Target.ID != prepared.GetOperationId() || proof.Target.Subject != withdrawalActor ||
		proof.Target.Environment != fixtureEnvironment || !proof.Target.RegisteredAt.Equal(sourceVersion) || prepared.GetCompleted() {
		t.Fatalf("prepared environment does not bind the exact source: %+v %v", proof, err)
	}
	if _, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), targetRequest); err == nil {
		t.Fatal("prepared environment is still a live controller target")
	}
	post(environmentPath+":replaceSpec", replaceBody(worker, "retired-target-test")).
		fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	public(ctx, http.MethodPost, preparePath, prepareBody, uuid.NewString(), "withdrawal-other-client").
		fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	newStage := fmt.Sprintf(`{"applicationId":%q,"name":"staging"}`, fixtureApplication)
	post("/iori/v1/environments", newStage).fail(t, 409, codes.AlreadyExists, "NAME_CONFLICT")
	forged := proof.Target
	forged.Environment = secondEnvironment
	foreignReceipt, err := envwithdrawal.Sign(receiptSigner, envwithdrawal.Receipt, forged, time.Now().UTC().Truncate(time.Microsecond), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	completeBody := func(receipt string) string {
		return fmt.Sprintf(`{"applicationId":%q,"expectedRevision":"2","withdrawalReceipt":%q}`, fixtureApplication, receipt)
	}
	post(completePath, completeBody(foreignReceipt)).fail(t, 409, codes.Aborted, "ENVIRONMENT_WITHDRAWAL_REQUIRED")

	// The independent Kaname owner is represented by a separate signing identity.
	signed, err := envwithdrawal.Sign(receiptSigner, envwithdrawal.Receipt, proof.Target,
		time.Now().UTC().Truncate(time.Microsecond), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	auth.parentDenied.Store(true)
	post(completePath, completeBody(signed)).fail(t, 403, codes.PermissionDenied, "FORBIDDEN_ACTION")
	auth.parentDenied.Store(false)
	for range 2 {
		finished := new(operation.Operation)
		post(completePath, completeBody(signed)).decode(t, finished)
		receipt := new(ioriv1.EnvironmentDeletionReceipt)
		if err := finished.GetResponse().UnmarshalTo(receipt); err != nil || finished.GetId() != prepared.GetOperationId() ||
			receipt.GetRevision() != 2 || receipt.GetResult() != "retired" {
			t.Fatalf("incorrect persisted withdrawal result: %v %v", finished, err)
		}
	}
	recovered := new(ioriv1.EnvironmentDeletionPreparation)
	post(preparePath, prepareBody).decode(t, recovered)
	if !recovered.GetCompleted() || recovered.GetOperationId() != prepared.GetOperationId() || recovered.GetWithdrawalPermit() != "" {
		t.Fatal("completed deletion did not recover the initial operation")
	}
	operationRead := new(operation.Operation)
	read("/operations/"+recovered.GetOperationId()).decode(t, operationRead)
	if !operationRead.GetDone() || operationRead.GetId() != prepared.GetOperationId() {
		t.Fatal("original operation cannot be read after the environment was removed")
	}
	recreated := new(operation.Operation)
	post("/iori/v1/environments", newStage).decode(t, recreated)
	reserved := new(ioriv1.EnvironmentReservationReceipt)
	if err := recreated.GetResponse().UnmarshalTo(reserved); err != nil ||
		reserved.GetEnvironment().GetEnvironmentId() == fixtureEnvironment {
		t.Fatalf("reuse of the name did not allocate a new ID: %v %v", recreated, err)
	}
	var revisions, history, current, slots int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iori.spec_revisions WHERE environment_id=$1),
		(SELECT count(*) FROM iori.assignment_generations WHERE environment_id=$1),
		(SELECT count(*) FROM iori.assignment_heads WHERE environment_id=$1),
		(SELECT count(*) FROM iori.controller_target_counts WHERE project_id=$2)`, fixtureEnvironment, fixtureProject).
		Scan(&revisions, &history, &current, &slots); err != nil || revisions != 2 || history != 1 || current != 0 || slots != 0 {
		t.Fatalf("fixture history or controller quota: revisions=%d generations=%d targets=%d slots=%d: %v", revisions, history, current, slots, err)
	}
}
