// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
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

const (
	withdrawalActor  = "user:usr-00000000000000021"
	withdrawalWorker = `{"schemaVersion":"1","components":[{"componentId":"catalog","kind":"worker","image":"registry.example.com/shop/catalog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replicas":1}]}`
)

type withdrawalAuthority struct {
	*assignmentAuthorities
	parentDenied atomic.Bool
	reservations sync.Map
}

func (a *withdrawalAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	switch bearer {
	case "withdrawal-other-client":
		return access.Actor{SubjectID: withdrawalActor, ClientID: "other", Level: 2, ExpiresAt: time.Now().Add(time.Minute)}, nil
	case "withdrawal-other-account":
		return access.Actor{SubjectID: withdrawalActor, ClientID: "dl01", AccountID: "acc-00000000000000002",
			Level: 2, ExpiresAt: time.Now().Add(time.Minute)}, nil
	}
	actor, err := a.assignmentAuthorities.Authenticate(ctx, bearer)
	if actor.SubjectID == "user:dl01" {
		actor.SubjectID, actor.Level = withdrawalActor, 2
	}
	return actor, err
}

func (a *withdrawalAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	kind, id, _ := strings.Cut(object, ":")
	_, reserved := a.reservations.Load(id)
	if actor.SubjectID == withdrawalActor {
		if object == "project:"+fixtureProject {
			return relation == "viewer" || relation == "editor", nil
		}
		if kind == "iori_application" && (id == fixtureApplication || reserved) {
			return relation == "v_readapplication" || relation == "v_reserveenvironment" && !a.parentDenied.Load(), nil
		}
		actor.SubjectID = "user:dl01"
	}
	if kind == "iori_environment" && reserved {
		object = "iori_environment:" + fixtureEnvironment
	}
	return a.assignmentAuthorities.Check(ctx, actor, object, relation)
}

func (a *withdrawalAuthority) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	if registered, found := a.reservations.Load(address.EnvironmentID); found {
		return registered == address, nil
	}
	return a.assignmentAuthorities.Confirmed(ctx, address)
}

func (a *withdrawalAuthority) ApplicationConfirmed(ctx context.Context, address store.Address) (bool, error) {
	if registered, found := a.reservations.Load(address.ApplicationID); found {
		return registered == address, nil
	}
	return a.assignmentAuthorities.ApplicationConfirmed(ctx, address)
}

func (a *withdrawalAuthority) CheckWithEvidence(ctx context.Context, target store.Environment, declaration *ioriv1.ApplicationSpec) (string, time.Time, error) {
	if registered, found := a.reservations.Load(target.Address.EnvironmentID); found && registered == target.Address {
		target.Address.EnvironmentID = fixtureEnvironment
	}
	return (testManifest{a.testAuthorities}).CheckWithEvidence(ctx, target, declaration)
}

type withdrawalControllerCredentials struct {
	assignmentCredentials
	withdrawal *withdrawalAuthority
}

func (a withdrawalControllerCredentials) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	return a.withdrawal.Check(ctx, actor, object, relation)
}

type withdrawalSuspensionOwner struct {
	statusOwnerFixture
	deny            atomic.Bool
	suspensionCalls atomic.Int32
}

func (o *withdrawalSuspensionOwner) VerifyCurrentSuspension(_ context.Context, query statusevidence.CurrentSuspension) error {
	o.suspensionCalls.Add(1)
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
	base.allowDatabaseOrder.Store(true)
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
	confirmWithdrawalRegistration(t, repo, address, store.ConfirmEnvironmentRPC, sourceVersion)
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
	svc, err := service.New(repo, auth, auth, auth, preconditions, service.SpecRules{
		CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, SelectWriteVersion: spec.WriteVersion,
		OffersDatabase: func(_ context.Context, actor access.Actor, address store.Address, version time.Time, rpc, class string) (time.Time, error) {
			registered, found := auth.reservations.Load(address.EnvironmentID)
			if !found || registered != address || actor.SubjectID != withdrawalActor || version.IsZero() ||
				rpc != ioriv1.EnvironmentService_ReplaceSpec_FullMethodName || class != spec.DatabaseClassPostgresSmall {
				return time.Time{}, nil
			}
			return time.Now().Add(time.Minute), nil
		},
	})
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

	write := func(body string) string {
		t.Helper()
		env := new(ioriv1.EnvironmentView)
		read(environmentPath).decode(t, env)
		base := env.GetWritePrecondition()
		post(environmentPath+":replaceSpec", replaceBody(body, base)).decode(t, new(operation.Operation))
		return base
	}
	write(withdrawalWorker)
	target, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), targetRequest)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, "activate-withdrawal-test"),
		fences.report(t, target, 1, time.Minute))
	checkBarrierReceipt(t, activated, err, 1)

	const vaultFixture = "ise-00000000000000001"
	addUnboundVaultItem := func() {
		t.Helper()
		mustExec(t, admin, `INSERT INTO iori.vault_items
			(account_id,project_id,application_id,environment_id,kind,item_id,name,source_at,creator_id,creator_kind,creator_client_id,last_version)
			VALUES ($1,$2,$3,$4,'secret',$5,'fixture-only',clock_timestamp(),$6,'user','dl01',1)`,
			fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, vaultFixture, withdrawalActor)
	}
	removeUnboundVaultItem := func() {
		t.Helper()
		mustExec(t, admin, `DELETE FROM iori.vault_items WHERE item_id=$1`, vaultFixture)
	}
	expectVaultDependency := func(body string) {
		t.Helper()
		proofCalls := suspension.suspensionCalls.Load()
		post(preparePath, body).fail(t, 409, codes.Aborted, "ENVIRONMENT_HAS_DEPENDENCIES")
		if suspension.suspensionCalls.Load() != proofCalls {
			t.Fatal("unbound Vault item did not preempt suspension proof")
		}
		assertNoWithdrawalIntent(t, repo, address)
	}
	activePrepareBody := strings.Replace(prepareBody, `:"2"`, `:"1"`, 1)
	addUnboundVaultItem()
	expectVaultDependency(activePrepareBody)
	removeUnboundVaultItem()
	post(preparePath, activePrepareBody).fail(t, 409, codes.Aborted, "ENVIRONMENT_SUSPEND_REQUIRED")

	stop := strings.Replace(withdrawalWorker, `"replicas":1`, `"replicas":1,"suspended":true`, 1)
	write(stop)
	observed := time.Now().UTC().Truncate(time.Millisecond)
	report := &ioriv1.StatusReport{AssignmentGeneration: 1, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(observed),
		Components: []*ioriv1.ComponentObservation{{ComponentId: "catalog", Kind: "worker", State: "suspended"}}}
	statusOp, err := controller.ReportStatus(barrierActor(ctx, controllerA, "suspended-withdrawal-test"),
		&ioriv1.ReportStatusRequest{EnvironmentId: fixtureEnvironment, Report: report})
	if err != nil || !statusOp.GetDone() {
		t.Fatalf("report suspension: %v", err)
	}
	read(statusPath).decode(t, new(ioriv1.RevisionStatus))
	suspension.deny.Store(true)
	post(preparePath, prepareBody).fail(t, 409, codes.Aborted, "ENVIRONMENT_SUSPEND_REQUIRED")
	suspension.deny.Store(false)
	post(preparePath, activePrepareBody).fail(t, 409, codes.Aborted, "SPEC_CONFLICT")

	addUnboundVaultItem()
	expectVaultDependency(prepareBody)
	// A dependency can appear after the service preflight. Exercise the SQL
	// guard with the exact confirmed suspension and the dependency still present.
	attempt := store.EnvironmentDeletionIntent{Address: address, OperationID: ids.NewID("ior"),
		SubjectID: withdrawalActor, ClientID: "dl01", StatusOperationID: statusOp.GetId(),
		Revision: 2, Generation: 1, SourceVersion: sourceVersion}
	if intent, err := repo.PrepareEnvironmentDeletion(ctx, attempt); !errors.Is(err, store.ErrRetirementDependencies) || intent != nil {
		t.Fatalf("PostgreSQL accepted preparation with a Vault dependency: %v, %v", intent, err)
	}
	assertNoWithdrawalIntent(t, repo, address)
	read(environmentPath).decode(t, new(ioriv1.EnvironmentView))
	removeUnboundVaultItem()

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
	post(environmentPath+":replaceSpec", replaceBody(withdrawalWorker, "retired-target-test")).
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
	t.Run("protected_active_environments", func(t *testing.T) {
		private := withdrawalControllerCredentials{assignmentCredentials{base, privateAudience}, auth}
		conn, _ := serveAssignmentControllersWithAuthority(t, svc, base, private)
		testProtectedActiveEnvironmentWithdrawals(t, repo, auth, public, ioriv1.NewInternalControllerServiceClient(conn), fences, suspension)
	})
}

func assertNoWithdrawalIntent(t *testing.T, repo *store.Store, address store.Address) {
	t.Helper()
	if intent, err := repo.ReadEnvironmentDeletionIntent(t.Context(), address); err != nil || intent != nil {
		t.Fatalf("blocked deletion persisted an intent: %v, %v", intent, err)
	}
}

func confirmWithdrawalRegistration(t *testing.T, repo *store.Store, address store.Address, rpc string, version time.Time) {
	t.Helper()
	hash := sha256.Sum256([]byte(address.ApplicationID + "/" + address.EnvironmentID))
	_, err := repo.ConfirmRegistration(t.Context(), store.ConfirmationRequest{
		Address: address, RPC: rpc, SubjectID: withdrawalActor, SubjectKind: "user", ClientID: "dl01",
		Key: uuid.NewString(), OperationID: ids.NewID("ior"), RequestID: uuid.NewString(),
		RequestHash: hash[:], RuleVersion: 1, NativeSourceVersion: version,
	}, func(store.Registration, *store.Receipt) (store.ProofBinding, error) {
		return store.ProofBinding{NativeSourceVersion: version}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func testProtectedActiveEnvironmentWithdrawals(t *testing.T, repo *store.Store, auth *withdrawalAuthority,
	public func(context.Context, string, string, string, string, string) httpResult,
	controller ioriv1.InternalControllerServiceClient, fences barrierFixture, suspension *withdrawalSuspensionOwner,
) {
	t.Helper()
	ctx := t.Context()
	const environments = "/iori/v1/environments"
	post := func(path, body string) httpResult {
		return public(ctx, http.MethodPost, path, body, uuid.NewString(), fixtureToken)
	}
	appOp, appReceipt := new(operation.Operation), new(ioriv1.ApplicationReservationReceipt)
	post("/iori/v1/applications", fmt.Sprintf(`{"projectId":%q,"name":"protected-withdrawal","initialEnvironmentName":"first-worker"}`, fixtureProject)).
		decode(t, appOp)
	if err := appOp.GetResponse().UnmarshalTo(appReceipt); err != nil {
		t.Fatal(err)
	}
	app := appReceipt.GetApplication()
	address := store.Address{AccountID: app.GetAccountId(), ProjectID: app.GetProjectId(), ApplicationID: app.GetApplicationId()}
	version := time.Now().UTC().Truncate(time.Microsecond)
	confirmWithdrawalRegistration(t, repo, address, store.ConfirmApplicationRPC, version)
	auth.reservations.Store(address.ApplicationID, address)

	reserveEnvironment := func(name string) string {
		t.Helper()
		op, receipt := new(operation.Operation), new(ioriv1.EnvironmentReservationReceipt)
		post(environments, fmt.Sprintf(`{"applicationId":%q,"name":%q}`, address.ApplicationID, name)).decode(t, op)
		if err := op.GetResponse().UnmarshalTo(receipt); err != nil {
			t.Fatal(err)
		}
		return receipt.GetEnvironment().GetEnvironmentId()
	}
	webWithDatabase := func(port int) string {
		return strings.Replace(webSpec(port), `"schemaVersion":"1"`,
			`"schemaVersion":"2","databaseRequests":[{"id":"primary","class":"postgres-small"}]`, 1)
	}
	const historicalJob = `{"schemaVersion":"1","components":[{"componentId":"catalog","kind":"job","image":"registry.example.com/shop/catalog@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","runKey":"initial"}]}`
	scaledWorker := strings.Replace(withdrawalWorker, `"replicas":1`, `"replicas":2`, 1)
	for _, target := range []struct {
		name, environmentID, origin, kind string
		specs                             [2]string
		deletedVaultItem                  bool
	}{
		{name: "initial_worker", environmentID: appReceipt.GetInitialEnvironment().GetEnvironmentId(), origin: store.CreateApplicationRPC,
			kind: "worker", specs: [2]string{withdrawalWorker, scaledWorker}},
		{name: "separate_web_with_database", environmentID: reserveEnvironment("postgres-web"), origin: store.CreateEnvironmentRPC,
			kind: "web", specs: [2]string{webWithDatabase(8080), webWithDatabase(8081)}},
		{name: "worker_with_historical_job", environmentID: reserveEnvironment("historical-job"), origin: store.CreateEnvironmentRPC,
			kind: "worker", specs: [2]string{historicalJob, withdrawalWorker}},
		{name: "worker_with_deleted_vault_item", environmentID: reserveEnvironment("deleted-vault-item"), origin: store.CreateEnvironmentRPC,
			kind: "worker", specs: [2]string{withdrawalWorker, scaledWorker}, deletedVaultItem: true},
	} {
		t.Run(target.name, func(t *testing.T) {
			ctx := t.Context()
			address := address
			address.EnvironmentID = target.environmentID
			confirmWithdrawalRegistration(t, repo, address, store.ConfirmEnvironmentRPC, version)
			auth.reservations.Store(address.EnvironmentID, address)
			origin, err := repo.ReadEnvironmentReservation(ctx, address)
			if err != nil || origin.RPC != target.origin {
				t.Fatalf("environment reservation origin = %q, want %q: %v", origin.RPC, target.origin, err)
			}

			path := environments + "/" + address.EnvironmentID
			post(path+":assignController", fmt.Sprintf(`{"controllerSubjectId":%q,"expectedGeneration":"0"}`, controllerA)).
				decode(t, new(operation.Operation))
			read := func() *ioriv1.EnvironmentView {
				t.Helper()
				view := new(ioriv1.EnvironmentView)
				public(ctx, http.MethodGet, path, "", "", fixtureToken).decode(t, view)
				return view
			}
			for i, declaration := range target.specs {
				op := new(operation.Operation)
				post(path+":replaceSpec", replaceBody(declaration, read().GetWritePrecondition())).decode(t, op)
				assertTargetReceipt(t, op, address.EnvironmentID, "saved", int64(i+1))
			}
			controllerRequest := &ioriv1.GetTargetRequest{EnvironmentId: address.EnvironmentID}
			getTarget := func() *ioriv1.ControllerTarget {
				t.Helper()
				current, err := controller.GetTarget(barrierActor(ctx, controllerA, ""), controllerRequest)
				if err != nil {
					t.Fatal(err)
				}
				return current
			}
			pending := getTarget()
			activated, err := controller.ReportAssignmentBarrier(barrierActor(ctx, controllerA, uuid.NewString()), fences.report(t, pending, 2, time.Minute))
			barrier := checkTargetBarrierReceipt(t, activated, err, 1, address.EnvironmentID)
			if !proto.Equal(barrier.GetAddress(), pending.GetTarget().GetAddress()) {
				t.Fatalf("activation receipt changed the target: %v", barrier)
			}
			before := getTarget()
			declaration := before.GetCurrent().GetSpec()
			components := declaration.GetComponents()
			if before.GetTarget().GetMode() != "active" || before.GetCurrent().GetRevision() != 2 ||
				len(components) != 1 || components[0].GetKind() != target.kind || components[0].GetSuspended() {
				t.Fatalf("expected an active, unsuspended %s at revision 2: %v", target.kind, before)
			}
			if target.kind == "web" {
				orders := declaration.GetDatabaseRequests()
				if len(orders) != 1 || orders[0].GetId() != "primary" || orders[0].GetClass() != spec.DatabaseClassPostgresSmall {
					t.Fatalf("active web declaration lacks its PostgreSQL order: %v", declaration)
				}
			}
			if target.specs[0] == historicalJob &&
				(len(before.GetWorkloadRetirements()) != 0 || len(before.GetRouteRetirements()) != 0 || before.GetMoreWorkloadRetirements()) {
				t.Fatalf("historical dependency fixture has a pending retirement: %v", before)
			}
			if target.deletedVaultItem {
				prepareDeletedWithdrawalVaultItem(t, repo, address)
			}
			if err := repo.CheckWithdrawalHistory(ctx, address, 1, components[0].GetComponentId()); !errors.Is(err, store.ErrRetirementRevision) {
				t.Fatalf("history for a stale revision returned %v", err)
			}

			prepare := func(revision int, key, token string) httpResult {
				body := fmt.Sprintf(`{"applicationId":%q,"expectedRevision":"%d"}`, address.ApplicationID, revision)
				return public(ctx, http.MethodPost, path+":prepareDeletion", body, key, token)
			}
			proofCalls := suspension.suspensionCalls.Load()
			for _, bearer := range []string{"withdrawal-other-client", "withdrawal-other-account"} {
				prepare(2, uuid.NewString(), bearer).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
			}
			prepare(1, uuid.NewString(), fixtureToken).fail(t, 409, codes.Aborted, "SPEC_CONFLICT")
			key := uuid.NewString()
			for _, retryKey := range []string{key, key, uuid.NewString()} {
				status := prepare(2, retryKey, fixtureToken).fail(t, 409, codes.Aborted, "ENVIRONMENT_HAS_DEPENDENCIES")
				info := new(errdetails.ErrorInfo)
				if err := status.GetDetails()[0].UnmarshalTo(info); err != nil ||
					info.GetMetadata()["nextAction"] != "retain_environment" || info.GetMetadata()["retryable"] != "false" {
					t.Fatalf("expected permanent dependency guidance: %v, %v", info, err)
				}
			}
			if reads := suspension.suspensionCalls.Load() - proofCalls; reads != 0 {
				t.Fatalf("blocked deletion read suspension evidence %d times", reads)
			}
			assertNoWithdrawalIntent(t, repo, address)
			if current := read().GetCurrent(); !proto.Equal(before.GetCurrent(), current) {
				t.Fatalf("blocked deletion changed the declaration: before %v, after %v", before.GetCurrent(), current)
			}
			if after := getTarget(); !proto.Equal(before, after) {
				t.Fatalf("blocked deletion changed the active assignment: before %v, after %v", before, after)
			}
		})
	}
}

func prepareDeletedWithdrawalVaultItem(t *testing.T, repo *store.Store, address store.Address) {
	t.Helper()
	request := store.VaultIntentRequest{
		Address: address, Kind: "secret", ItemID: ids.NewHyphenID("ise"), Name: "fixture-only",
		Actor: store.Creator{SubjectID: withdrawalActor, SubjectKind: "user", ClientID: "dl01"}, Keys: []string{"token"},
		Fingerprint: store.VaultFingerprint{RuleVersion: 1, KeyID: "withdrawal-test", MAC: sha256.Sum256([]byte("fixture-only"))},
		Path: func(itemID string, version int64, operationID string) (string, error) {
			return fmt.Sprintf("withdrawal-test/%s/%d/%s", itemID, version, operationID), nil
		},
	}
	for version, action := range []string{"create", "delete"} {
		request.Action, request.ExpectedVersion = action, int64(version)
		request.OperationID, request.Nonce, request.Key, request.RequestID = ids.NewID("ior"), uuid.NewString(), uuid.NewString(), uuid.NewString()
		intent, err := repo.ReserveVaultIntent(t.Context(), request)
		if err != nil {
			t.Fatalf("reserve Vault %s: %v", action, err)
		}
		committed, err := repo.CommitVaultIntent(t.Context(), *intent)
		if err != nil || committed.State != store.VaultIntentCommitted || committed.Item == nil ||
			(committed.Item.DeletedAt != nil) != (action == "delete") {
			t.Fatalf("commit Vault %s: %v, %v", action, committed, err)
		}
	}
}
