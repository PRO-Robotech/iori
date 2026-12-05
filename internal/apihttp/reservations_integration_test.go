// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type reservationAuthorities struct {
	*testAuthorities
	denyEnvironment atomic.Bool
	denyApplication atomic.Bool
	noProjectRead   atomic.Bool
}

const differentAccountToken = "w2-same-subject-second-account"

func (a *reservationAuthorities) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if bearer == differentAccountToken {
		actor, err := a.testAuthorities.Authenticate(ctx, fixtureToken)
		actor.AccountID = "acc-00000000000000002"
		return actor, err
	}
	return a.testAuthorities.Authenticate(ctx, bearer)
}

func (a *reservationAuthorities) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor.SubjectID != "user:dl01" {
		return false, nil
	}
	if object == "project:"+fixtureProject {
		return relation == "viewer" || (relation == "editor" && !a.denyApplication.Load()), nil
	}
	kind, _, _ := strings.Cut(object, ":")
	if kind == "iori_application" {
		return relation == "v_readapplication" || (relation == "v_reserveenvironment" && !a.denyEnvironment.Load()), nil
	}
	return false, nil
}

func (a *reservationAuthorities) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	if a.noProjectRead.Load() {
		return service.ProjectReference{}, false, errors.New("test registration dependency unavailable")
	}
	if id != fixtureProject {
		return service.ProjectReference{}, false, nil
	}
	return service.ProjectReference{AccountID: fixtureAccount, ProjectID: fixtureProject}, true, nil
}

func (a *reservationAuthorities) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address.AccountID == fixtureAccount && address.ProjectID == fixtureProject && address.ApplicationID != "", nil
}

func TestW2Reservations(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestW2Reservations$' to start the isolated PostgreSQL fixture")
	}
	ctx := t.Context()
	const database = "iori_w2_reservation_test"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_w2_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_w2_runtime`)
	baseAuthorities := new(testAuthorities)
	authorities := &reservationAuthorities{testAuthorities: baseAuthorities}
	repo, err := store.New(testPoolInDB(t, socket, "iori_w2_runtime", database), baseAuthorities)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewPreconditionKeys("w2", map[string][]byte{"w2": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authorities, baseAuthorities, testManifest{baseAuthorities}, keys,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authorities)
	if err != nil {
		t.Fatal(err)
	}
	request := serveHTTP(t, svc, authorities)
	const key = "w2-canonical-reservation"
	const applications = "/iori/v1/applications"
	const environments = "/iori/v1/environments"
	body := fmt.Sprintf(`{"projectId":%q,"name":"w2-app","initialEnvironmentName":"staging"}`, fixtureProject)
	post := func(path, payload, idemKey string) httpResult {
		return request(ctx, http.MethodPost, path, payload, idemKey, fixtureToken)
	}
	applicationOp := new(operation.Operation)
	post(applications, body, key).decode(t, applicationOp)
	application := new(ioriv1.ApplicationReservationReceipt)
	if !applicationOp.GetDone() || applicationOp.GetResponse().UnmarshalTo(application) != nil {
		t.Fatalf("invalid application reservation operation: %v", applicationOp)
	}
	app, env := application.GetApplication(), application.GetInitialEnvironment()
	if app.GetAccountId() != fixtureAccount || app.GetProjectId() != fixtureProject ||
		env.GetApplicationId() != app.GetApplicationId() || env.GetAccountId() != fixtureAccount ||
		env.GetProjectId() != fixtureProject || app.GetApplicationId() == "" || env.GetEnvironmentId() == "" {
		t.Fatalf("reservation does not have one canonical parent: %v", application)
	}
	var appAt, envAt time.Time
	var appPending, envPending bool
	if err := admin.QueryRow(ctx, `SELECT a.created_at, e.created_at, NOT a.confirmed, NOT e.confirmed
		FROM iori.applications a JOIN iori.environments e USING (account_id, project_id, application_id)
		WHERE a.application_id = $1 AND e.environment_id = $2`, app.GetApplicationId(), env.GetEnvironmentId()).
		Scan(&appAt, &envAt, &appPending, &envPending); err != nil {
		t.Fatal(err)
	}
	if !appAt.Equal(application.GetCommittedAt().AsTime()) || !envAt.Equal(appAt) || !appPending || !envPending {
		t.Fatalf("application and first environment were not atomically reserved at one instant")
	}
	replayed := new(operation.Operation)
	post(applications, body, key).decode(t, replayed)
	if !proto.Equal(applicationOp, replayed) {
		t.Fatalf("duplicate reservation returned a different operation: %v", replayed)
	}
	changed := fmt.Sprintf(`{"projectId":%q,"name":"w2-different","initialEnvironmentName":"staging"}`, fixtureProject)
	post(applications, changed, key).fail(t, 409, codes.Aborted, "IDEMPOTENCY_CONFLICT")
	post(applications, body, "w2-another-reservation").fail(t, 409, codes.AlreadyExists, "NAME_CONFLICT")
	as := func(bearer string) func(method, path string) httpResult {
		return func(method, path string) httpResult { return request(ctx, method, path, "", "", bearer) }
	}
	assertPublicTerminalOperation(t, as(fixtureToken), applicationOp)
	assertPublicHiddenOperation(t, as(ciToken), applicationOp.GetId())
	assertPublicHiddenOperation(t, as(differentAccountToken), applicationOp.GetId())
	request(ctx, http.MethodPost, applications, body, key, differentAccountToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	t.Run("application_receipt_after_project_editor_revocation", func(t *testing.T) {
		authorities.denyApplication.Store(true)
		defer authorities.denyApplication.Store(false)
		assertPublicHiddenOperation(t, as(fixtureToken), applicationOp.GetId())
		post(applications, body, key).fail(t, http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
	})
	authorities.noProjectRead.Store(true)
	post(applications, body, key).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	for _, route := range []struct{ method, suffix string }{{http.MethodGet, ""}, {http.MethodPost, ":cancel"}} {
		as(fixtureToken)(route.method, "/operations/"+applicationOp.GetId()+route.suffix).
			fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	}
	authorities.noProjectRead.Store(false)

	environmentBody := fmt.Sprintf(`{"applicationId":%q,"name":"production"}`, app.GetApplicationId())
	post(environments, environmentBody, key).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	mustExec(t, admin, `UPDATE iori.applications SET confirmed = true WHERE application_id = $1`, app.GetApplicationId())
	environmentOp := new(operation.Operation)
	environmentRequestID := post(environments, environmentBody, key).decode(t, environmentOp)
	extra := new(ioriv1.EnvironmentReservationReceipt)
	if !environmentOp.GetDone() || environmentOp.GetId() == applicationOp.GetId() ||
		environmentOp.GetResponse().UnmarshalTo(extra) != nil || extra.GetEnvironment().GetApplicationId() != app.GetApplicationId() ||
		extra.GetEnvironment().GetEnvironmentId() == env.GetEnvironmentId() || extra.GetEnvironment().GetEnvironmentId() == "" {
		t.Fatalf("additional environment did not have its own scoped reservation receipt: %v", environmentOp)
	}
	var extraAt time.Time
	if err := admin.QueryRow(ctx, "SELECT created_at FROM iori.environments WHERE environment_id = $1",
		extra.GetEnvironment().GetEnvironmentId()).Scan(&extraAt); err != nil ||
		!extraAt.Equal(extra.GetCommittedAt().AsTime()) || !extraAt.Equal(environmentOp.GetCreatedAt().AsTime()) {
		t.Fatalf("Environment.Create receipt and reservation have different times: %s / %v (%v)", extraAt, extra, err)
	}
	environmentReplay := new(operation.Operation)
	environmentReplayID := post(environments, environmentBody, key).decode(t, environmentReplay)
	if environmentReplayID == environmentRequestID || !proto.Equal(environmentOp, environmentReplay) {
		t.Fatalf("Environment.Create replay changed the reserved environment or attempt ID: %v", environmentReplay)
	}
	assertPublicTerminalOperation(t, as(fixtureToken), environmentOp)
	authorities.denyEnvironment.Store(true)
	post(environments, environmentBody, key).fail(t, 403, codes.PermissionDenied, "FORBIDDEN_ACTION")
	assertPublicHiddenOperation(t, as(fixtureToken), environmentOp.GetId())
	var matchingOperations, matchingAudit int
	if err := admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM iori.operation_receipts WHERE application_id = $1),
		(SELECT count(*) FROM iori.audit_events WHERE application_id = $1)`, app.GetApplicationId()).
		Scan(&matchingOperations, &matchingAudit); err != nil || matchingOperations != 2 || matchingAudit != 2 {
		t.Fatalf("expected exactly two reservation receipts and audit rows: %d, %d, %v", matchingOperations, matchingAudit, err)
	}

	const implicitKey = "w2-implicit-names"
	implicit := fmt.Sprintf(`{"projectId":%q}`, fixtureProject)
	explicitEmpty := fmt.Sprintf(`{"projectId":%q,"name":"","initialEnvironmentName":""}`, fixtureProject)
	generated, generatedReplay := new(operation.Operation), new(operation.Operation)
	post(applications, implicit, implicitKey).decode(t, generated)
	post(applications, explicitEmpty, implicitKey).decode(t, generatedReplay)
	if !proto.Equal(generated, generatedReplay) {
		t.Fatal("omitted and explicitly empty names did not recover the same IDs")
	}
	generatedIDs := new(ioriv1.ApplicationReservationReceipt)
	if err := generated.GetResponse().UnmarshalTo(generatedIDs); err != nil {
		t.Fatal(err)
	}
	var generatedAppName, generatedEnvName string
	if err := admin.QueryRow(ctx, `SELECT a.name, e.name FROM iori.applications a
		JOIN iori.environments e USING (account_id, project_id, application_id)
		WHERE a.application_id = $1 AND e.environment_id = $2`, generatedIDs.GetApplication().GetApplicationId(),
		generatedIDs.GetInitialEnvironment().GetEnvironmentId()).Scan(&generatedAppName, &generatedEnvName); err != nil ||
		generatedAppName != generatedIDs.GetApplication().GetApplicationId() || generatedEnvName != generatedIDs.GetInitialEnvironment().GetEnvironmentId() {
		t.Fatalf("omitted names did not use the persisted IDs: %v", err)
	}
	authorities.denyEnvironment.Store(false)
	t.Run("CLIHTTPS", func(t *testing.T) {
		testW2ReservationsCLIHTTPS(t, svc, authorities, admin, app.GetApplicationId())
	})
}
