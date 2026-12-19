// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadEnrollmentUsesTheProtectedApplicationOperation(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh to start the isolated PostgreSQL fixture")
	}
	const database, role = "iori_workload_api", "iori_workload_api_runtime"
	const cluster, audience = "workload-cluster", "https://openbao.example/workload"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	mustExec(t, admin, "GRANT iori_runtime TO "+role)
	base := new(testAuthorities)
	actor := access.Actor{SubjectID: "user:" + ids.NewID("usr"), AccountID: ids.NewID("acc"), ClientID: "primary",
		Level: 1, ExpiresAt: time.Now().Add(time.Hour)}
	auth := &workloadEnrollmentAuthority{confirmationAuthority: &confirmationAuthority{testAuthorities: base}, actor: actor,
		project: ids.NewID("prj"), version: time.Now().UTC().Truncate(time.Microsecond)}
	repo, err := store.New(testPoolInDB(t, socket, role, database), base)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewPreconditionKeys("enrollment", map[string][]byte{"enrollment": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, auth, auth, testManifest{base}, keys, service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, auth)
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys("enroll", map[string][]byte{"enroll": bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithCatalog(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := regproof.NewVerifier("test-audience", []regproof.TrustedKey{{Issuer: "approver", KeyID: "test-key",
		PublicKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey),
		Scopes:    []regproof.Scope{{Kind: regproof.Application, AccountID: actor.AccountID, ProjectID: auth.project, ProvisionerProfile: "test-profile"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithConfirmation(service.ConfirmationConfig{Registry: auth, Initiators: auth, Proofs: verifier, CatalogRevision: "catalog",
		ModelRevision: "model", ModelDigest: "sha256:" + strings.Repeat("0", 64),
		Provisioners: []service.ProvisionerProfile{{SubjectID: "service_account:provisioner", ClientID: "test-key", Name: "test-profile"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	workload := store.WorkloadEnrollment{ClusterID: cluster, Audience: audience, NativeSourceVersion: auth.version, ServiceAccountOperationID: ids.NewID("iop"),
		ExpiresAt: auth.version.Add(time.Hour), ServiceAccountID: ids.NewID("sva"), ClientID: ids.NewID("soc"), KanameOperationID: ids.NewID("iop")}
	verifications := 0
	svc, err = svc.WithWorkloadEnrollment(service.WorkloadEnrollmentConfig{ClusterID: cluster, Audience: audience,
		Authenticate: func(_ context.Context, raw string) (access.Actor, error) {
			registration := actor
			registration.ClientID, registration.Level = "registration", 2
			if raw == "foreign-registration" {
				registration.SubjectID = "user:" + ids.NewID("usr")
			} else if raw != "original-registration" {
				return access.Actor{}, access.ErrUnauthenticated
			}
			return registration, nil
		}, Verify: func(_ context.Context, got store.WorkloadEnrollment, candidate access.Actor, raw string) error {
			verifications++
			if candidate.SubjectID != actor.SubjectID || raw != "original-registration" || got != workload {
				return service.ErrWorkloadIssuanceRejected
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := apihttp.New(svc, auth, true)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, key, credential string) httpResult {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer primary-token")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		if credential != "" {
			r.Header.Set(wirejson.RegistrationAuthorizationHeader, "Bearer "+credential)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return httpResult{status: w.Code, header: w.Header(), body: w.Body.Bytes()}
	}
	op := new(operation.Operation)
	profile := "v1-" + strings.Repeat("1", 64)
	reserveBody := fmt.Sprintf(`{"projectId":%q,"recoveryProfile":%q}`, auth.project, profile)
	reserveKey := ids.NewID("ior")
	call(http.MethodPost, "/iori/v1/applications", reserveBody, reserveKey, "").decode(t, op)
	app := new(ioriv1.ApplicationReservationReceipt)
	if !op.GetDone() || op.GetResponse().UnmarshalTo(app) != nil || app.GetRecoveryProfile() != profile {
		t.Fatal("invalid Application reservation")
	}
	recoveredReservation, replayedReservation := new(operation.Operation), new(operation.Operation)
	call(http.MethodGet, "/operations/"+op.GetId(), "", "", "").decode(t, recoveredReservation)
	call(http.MethodPost, "/iori/v1/applications", reserveBody, reserveKey, "").decode(t, replayedReservation)
	if !proto.Equal(op, recoveredReservation) || !proto.Equal(op, replayedReservation) {
		t.Fatal("recovery profile changed on readback or replay")
	}
	otherProfile := "v1-" + strings.Repeat("2", 64)
	changedReserve := strings.Replace(reserveBody, profile, otherProfile, 1)
	call(http.MethodPost, "/iori/v1/applications", changedReserve, reserveKey, "").fail(t, 409, codes.Aborted, "IDEMPOTENCY_CONFLICT")
	recoveryPath := "/iori/v1/reservations/" + op.GetId() + ":recoverRegistration"
	readRecovery := fmt.Sprintf(`{"recoveryProfile":%q}`, profile)
	claimRecovery := fmt.Sprintf(`{"recoveryProfile":%q,"claimWorkload":true,"clusterId":%q,"workloadAudience":%q}`, profile, cluster, audience)
	var draft ioriv1.RegistrationRecovery
	call(http.MethodPost, recoveryPath, readRecovery, "", "").decode(t, &draft)
	if !proto.Equal(draft.GetAddress(), app.GetInitialEnvironment()) || draft.GetApplication() != nil || draft.GetEnvironment() != nil {
		t.Fatal("the unconfirmed recovery selected another address or returned a confirmation")
	}
	call(http.MethodPost, recoveryPath, claimRecovery, ids.NewID("ior"), "").fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
	auth.actor.ClientID = "other-primary-client"
	call(http.MethodGet, "/operations/"+op.GetId(), "", "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodPost, recoveryPath, readRecovery, "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.ClientID = actor.ClientID
	auth.actor.AccountID = ids.NewID("acc")
	call(http.MethodPost, recoveryPath, readRecovery, "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.AccountID = actor.AccountID
	altered := strings.Replace(readRecovery, profile, otherProfile, 1)
	call(http.MethodPost, recoveryPath, altered, "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	workload.Address = store.Address{AccountID: actor.AccountID, ProjectID: auth.project, ApplicationID: app.GetApplication().GetApplicationId()}
	auth.application = workload.Address.ApplicationID
	path := "/iori/v1/applications/" + auth.application
	confBody := fmt.Sprintf(`{"kanameSourceVersion":%q}`, auth.version.Format(time.RFC3339Nano))
	appConfirmation, envConfirmation := new(operation.Operation), new(operation.Operation)
	call(http.MethodPost, path+":confirmRegistration", confBody, ids.NewID("ior"), "").decode(t, appConfirmation)
	auth.environment = app.GetInitialEnvironment().GetEnvironmentId()
	call(http.MethodPost, "/iori/v1/environments/"+auth.environment+":confirmRegistration", confBody,
		ids.NewID("ior"), "").decode(t, envConfirmation)
	wrongCluster := strings.Replace(claimRecovery, cluster, "other-cluster", 1)
	call(http.MethodPost, recoveryPath, wrongCluster, ids.NewID("ior"), "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	firstClaim, secondClaim := ids.NewID("ior"), ids.NewID("ior")
	type claimReply struct {
		key    string
		result httpResult
	}
	replies := make(chan claimReply, 2)
	for _, key := range []string{firstClaim, secondClaim} {
		go func() {
			replies <- claimReply{key: key, result: call(http.MethodPost, recoveryPath, claimRecovery, key, "")}
		}()
	}
	var winner string
	for range 2 {
		reply := <-replies
		var state ioriv1.RegistrationRecovery
		reply.result.decode(t, &state)
		if state.GetApplication().GetOperationId() != appConfirmation.GetId() ||
			state.GetEnvironment().GetOperationId() != envConfirmation.GetId() ||
			!proto.Equal(state.GetAddress(), app.GetInitialEnvironment()) {
			t.Fatal("recovered registration state differs")
		}
		if state.GetWorkloadClaimed() {
			if winner != "" {
				t.Fatal("two journals claimed the same initial workload creation")
			}
			winner = reply.key
		}
	}
	if winner == "" {
		t.Fatal("neither journal claimed initial workload creation")
	}
	var replayedClaim ioriv1.RegistrationRecovery
	call(http.MethodPost, recoveryPath, claimRecovery, winner, "").decode(t, &replayedClaim)
	if !replayedClaim.GetWorkloadClaimed() {
		t.Fatal("the original journal cannot repeat its claim")
	}
	input := fmt.Sprintf(`{"clusterId":%q,"serviceAccountId":%q,"clientId":%q,"kanameOperationId":%q,"serviceAccountOperationId":%q,"expiresAt":%q}`,
		cluster, workload.ServiceAccountID, workload.ClientID, workload.KanameOperationID, workload.ServiceAccountOperationID, workload.ExpiresAt.Format(time.RFC3339Nano))
	path += ":enrollWorkloadIdentity"
	key := ids.NewID("ior")
	call(http.MethodPost, path, input, key, "").fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	call(http.MethodPost, path, input, key, "foreign-registration").fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	for _, id := range []string{"", ids.NewID("ior"), workload.KanameOperationID} {
		bad := strings.Replace(input, workload.ServiceAccountOperationID, id, 1)
		call(http.MethodPost, path, bad, key, "original-registration").fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	}
	wrongKey := strings.Replace(input, workload.ClientID, ids.NewID("soc"), 1)
	call(http.MethodPost, path, wrongKey, key, "original-registration").fail(t, 400, codes.InvalidArgument, "EVIDENCE_INVALID")
	if saved, err := repo.ReadWorkloadEnrollment(t.Context(), workload.Address, cluster); err != nil || saved != nil {
		t.Fatalf("rejected issuance persisted an enrollment: %+v, %v", saved, err)
	}
	first, replay, recovered := new(operation.Operation), new(operation.Operation), new(operation.Operation)
	call(http.MethodPost, path, input, key, "original-registration").decode(t, first)
	call(http.MethodPost, path, input, key, "original-registration").decode(t, replay)
	call(http.MethodGet, "/operations/"+first.GetId(), "", "", "").decode(t, recovered)
	receipt := new(ioriv1.WorkloadEnrollmentReceipt)
	if verifications != 2 || !first.GetDone() || first.GetMetadata() != nil || first.GetResponse().UnmarshalTo(receipt) != nil ||
		receipt.GetApplication().GetApplicationId() != auth.application || receipt.GetResult() != store.ResultWorkloadEnrolled ||
		!proto.Equal(first, replay) || !proto.Equal(first, recovered) {
		t.Fatal("enrollment did not preserve an exact terminal operation across replay and GET")
	}
	if saved, err := repo.ReadWorkloadEnrollment(t.Context(), workload.Address, cluster); err != nil || saved == nil || *saved != workload {
		t.Fatalf("committed enrollment scope differs: %+v, %v", saved, err)
	}
	plain := "/iori/v1/applications/" + auth.application
	current := plain + "?workloadEnrollmentOperationId=" + first.GetId()
	discover := plain + "?currentWorkloadEnrollment=true"
	get := func(uri string) httpResult { return call(http.MethodGet, uri, "", "", "") }
	var application ioriv1.Application
	get(plain).decode(t, &application)
	if application.GetWorkloadEnrollment() != nil {
		t.Fatal("a regular Application read disclosed the binding")
	}
	if response := get(discover); response.status != http.StatusUnauthorized {
		t.Fatalf("low assurance recovery got HTTP %d", response.status)
	}
	if response := get(current); response.status != http.StatusUnauthorized {
		t.Fatalf("low assurance caller got HTTP %d", response.status)
	}
	auth.actor.Level = 2
	get(current).decode(t, &application)
	link := application.GetWorkloadEnrollment()
	if link.GetClusterId() != cluster || link.GetServiceAccountId() != workload.ServiceAccountID ||
		link.GetClientId() != workload.ClientID || link.GetAudience() != workload.Audience ||
		link.GetServiceAccountOperationId() != workload.ServiceAccountOperationID ||
		link.GetOperationId() != first.GetId() || link.GetKanameOperationId() != workload.KanameOperationID ||
		!link.GetExpiresAt().AsTime().Equal(workload.ExpiresAt) {
		t.Fatal("the returned binding does not match its current enrollment")
	}
	var discovered ioriv1.Application
	get(discover).decode(t, &discovered)
	if !proto.Equal(&discovered, &application) {
		t.Fatal("owner recovery and exact receipt do not resolve to the same enrollment")
	}
	for _, query := range []string{"", "false", "1", "%74rue", "true&currentWorkloadEnrollment=true",
		"true&workloadEnrollmentOperationId=" + first.GetId(), "true&extra=1"} {
		get(plain+"?currentWorkloadEnrollment="+query).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	}
	get(plain+"?workloadEnrollmentOperationId="+ids.NewID("ior")).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	for _, query := range []string{"", ids.NewID("iop"), first.GetId() + "&workloadEnrollmentOperationId=" + first.GetId(), first.GetId() + "&extra=1"} {
		get(plain+"?workloadEnrollmentOperationId="+query).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	}
	auth.actor.SubjectID = "user:" + ids.NewID("usr")
	get(discover).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.SubjectID = actor.SubjectID
	auth.actor.ClientID = "another"
	get(discover).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	get(current).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.ClientID = actor.ClientID
	auth.denied = true
	get(discover).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	get(current).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodGet, "/operations/"+first.GetId(), "", "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
}

type workloadEnrollmentAuthority struct {
	*confirmationAuthority
	actor       access.Actor
	project     string
	application string
	environment string
	version     time.Time
	denied      bool
}

func (a *workloadEnrollmentAuthority) Authenticate(_ context.Context, token string) (access.Actor, error) {
	if token != "primary-token" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return a.actor, nil
}

func (a *workloadEnrollmentAuthority) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	return service.ProjectReference{AccountID: a.actor.AccountID, ProjectID: a.project}, id == a.project, nil
}

func (a *workloadEnrollmentAuthority) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address == (store.Address{AccountID: a.actor.AccountID, ProjectID: a.project, ApplicationID: a.application}), nil
}

func (a *workloadEnrollmentAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	allowed := object == "project:"+a.project && (relation == "viewer" || relation == "editor" || relation == "admin") ||
		object == "iori_application:"+a.application && (relation == "v_confirmapplicationregistration" || relation == "v_confirmenvironmentregistration" || relation == "v_readapplication")
	return !a.denied && actor.SubjectID == a.actor.SubjectID && allowed, nil
}

func (a *workloadEnrollmentAuthority) CheckRegistration(_ context.Context, query service.RegistrationQuery) (service.RegistrationSnapshot, error) {
	if (query.Object != "iori_application:"+a.application && query.Object != "iori_environment:"+a.environment) || query.SourceVersion != a.version.Format(time.RFC3339Nano) ||
		query.ExpectedNativeCreator != a.actor.SubjectID {
		return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
	}
	return service.RegistrationSnapshot{RegistrationQuery: query, Outcome: service.RegistrationConfirmed,
		ObservedAt: time.Now().UTC(), NativeCreatorMatched: true}, nil
}
