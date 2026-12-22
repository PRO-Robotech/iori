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
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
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
	const database, role = "iori_workload_api_test", "iori_workload_api_runtime"
	const cluster, audience = "workload-cluster", "https://openbao.example/workload"
	const primaryAudience, registrationAudience = "iori-api", "https://kaname.invalid"
	const registrationBearer = "original-registration"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	mustExec(t, admin, "GRANT iori_runtime TO "+role)
	base := new(testAuthorities)
	actor := access.Actor{SubjectID: "user:" + ids.NewID("usr"), AccountID: ids.NewID("acc"), ClientID: "primary",
		Level: 1, DirectAudience: primaryAudience, ExpiresAt: time.Now().Add(time.Hour)}
	auth := &workloadEnrollmentAuthority{confirmationAuthority: &confirmationAuthority{testAuthorities: base}, actor: actor,
		account: actor.AccountID, project: ids.NewID("prj"), version: time.Now().UTC().Truncate(time.Microsecond)}
	db, err := store.New(testPoolInDB(t, socket, role, database), base)
	if err != nil {
		t.Fatal(err)
	}
	repo := &workloadRecoveryRepository{Store: db}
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
	registrationRevoked := false
	var observedReservation string
	var observeMode string
	observe := func(_ context.Context, receipt store.Receipt, registration access.Actor, raw string, query service.WorkloadObservationQuery) (*ioriv1.RegistrationWorkloadObservation, error) {
		if receipt.ID != observedReservation || receipt.SubjectID != actor.SubjectID || receipt.Address.AccountID != actor.AccountID ||
			receipt.Address.ApplicationID != workload.Address.ApplicationID || receipt.CommittedAt.IsZero() ||
			raw != registrationBearer || registration.SubjectID != actor.SubjectID || registration.ClientID != "registration" || registration.Level != 2 {
			t.Fatal("observation did not use the original reservation, user and registration credential")
		}
		if observeMode == "revoke" {
			registrationRevoked = true
		}
		if observeMode == "missing" {
			return nil, service.ErrWorkloadIssuanceRejected
		}
		if observeMode == "known" && (query.ServiceAccountID != workload.ServiceAccountID ||
			query.ServiceAccountOperationID != workload.ServiceAccountOperationID || query.Issuance) {
			t.Fatal("lost known service account or operation")
		}
		proof := &ioriv1.RegistrationWorkloadObservation{ServiceAccountId: workload.ServiceAccountID,
			ServiceAccountOperationId: workload.ServiceAccountOperationID}
		if query.Issuance || observeMode == "unexpected-issue" {
			proof.ClientId = proto.String(workload.ClientID)
			proof.KanameOperationId = proto.String(workload.KanameOperationID)
		}
		return proof, nil
	}
	svc, err = svc.WithWorkloadEnrollment(service.WorkloadEnrollmentConfig{ClusterID: cluster, Audience: audience, Observe: observe,
		Authenticate: func(_ context.Context, raw string) (access.Actor, error) {
			registration := actor
			registration.ClientID, registration.DirectAudience, registration.Level = "registration", registrationAudience, 2
			switch raw {
			case registrationBearer:
				if registrationRevoked {
					return access.Actor{}, access.ErrUnauthenticated
				}
			case "account-inferred-registration":
				registration.AccountID = ""
			case "foreign-registration":
				registration.SubjectID = "user:" + ids.NewID("usr")
			case "different-registration-client":
				registration.ClientID = "another-registration"
			case "different-registration-account":
				registration.AccountID = ids.NewID("acc")
			case "different-registration-audience":
				registration.DirectAudience = "https://other-kaname.invalid"
			case "delegated-registration":
				registration.DirectAudience = ""
			case "acr1-registration":
				registration.Level = 1
			case "expired-registration":
				registration.ExpiresAt = time.Now().Add(-time.Minute)
			default:
				return access.Actor{}, access.ErrUnauthenticated
			}
			return registration, nil
		}, Verify: func(_ context.Context, got store.WorkloadEnrollment, candidate access.Actor, raw string) error {
			verifications++
			if candidate.SubjectID != actor.SubjectID || raw != registrationBearer || got != workload {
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
	call := func(method, path, body, key, credential string, modify ...func(*http.Request)) httpResult {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer primary-token")
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if credential != "" {
			r.Header.Set(wirejson.RegistrationAuthorizationHeader, "Bearer "+credential)
		}
		for _, change := range modify {
			change(r)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return httpResult{status: w.Code, header: w.Header(), body: w.Body.Bytes()}
	}
	op := new(operation.Operation)
	pin := registrationrecovery.Profile{
		APIOrigin: "https://iori.invalid", PrimaryPortalOrigin: "https://console.invalid",
		PrimaryAudience: primaryAudience, PrimaryClientID: actor.ClientID,
		RegistrationAudience: registrationAudience, RegistrationPortalOrigin: "https://register.invalid",
		RegistrationClientID: "registration", ClusterID: cluster, WorkloadTrustDigest: "sha256:" + strings.Repeat("1", 64),
	}
	profile := pin.Digest()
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
	claimRecovery := fmt.Sprintf(`{"recoveryProfile":%q,"claimWorkload":true,"clusterId":%q,"workloadAudience":%q,`+
		`"claimProfile":{"apiOrigin":%q,"primaryPortalOrigin":%q,"registrationPortalOrigin":%q,"workloadTrustDigest":%q}}`,
		profile, cluster, audience, pin.APIOrigin, pin.PrimaryPortalOrigin, pin.RegistrationPortalOrigin, pin.WorkloadTrustDigest)
	var draft ioriv1.RegistrationRecovery
	call(http.MethodPost, recoveryPath, readRecovery, "", "").decode(t, &draft)
	if !proto.Equal(draft.GetAddress(), app.GetInitialEnvironment()) || draft.GetApplication() != nil ||
		draft.GetEnvironment() != nil || draft.WorkloadClaimed != nil {
		t.Fatal("unconfirmed recovery returned an unexpected address, stage or claim")
	}
	auth.actor.Level = 2
	call(http.MethodPost, recoveryPath, claimRecovery, ids.NewID("ior"), registrationBearer).
		fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
	auth.actor.Level = 1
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
	testClaimProtection(t, call, auth, repo, recoveryPath, readRecovery, claimRecovery, registrationBearer, pin, audience, &registrationRevoked)
	auth.actor.Level, auth.actor.AccountID = 2, ""
	firstClaim, secondClaim := ids.NewID("ior"), ids.NewID("ior")
	type claimReply struct {
		key    string
		result httpResult
	}
	replies := make(chan claimReply, 2)
	for _, key := range []string{firstClaim, secondClaim} {
		go func() {
			replies <- claimReply{key: key, result: call(http.MethodPost, recoveryPath, claimRecovery, key, "account-inferred-registration")}
		}()
	}
	var winner string
	for range 2 {
		reply := <-replies
		var state ioriv1.RegistrationRecovery
		reply.result.decode(t, &state)
		if state.GetApplication().GetOperationId() != appConfirmation.GetId() ||
			state.GetEnvironment().GetOperationId() != envConfirmation.GetId() ||
			!proto.Equal(state.GetAddress(), app.GetInitialEnvironment()) || state.WorkloadClaimed == nil {
			t.Fatal("recovered registration state or explicit claim decision differs")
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
	call(http.MethodPost, recoveryPath, claimRecovery, winner, "account-inferred-registration").decode(t, &replayedClaim)
	if !replayedClaim.GetWorkloadClaimed() {
		t.Fatal("the original journal cannot repeat its claim")
	}
	// A second admin console can acquire the key grant for an account
	// created by the first. Neither missing evidence nor a revoked OAuth
	// session can consume the new grant.
	observedReservation = op.GetId()
	stepRequest := func(step, extra, key string) httpResult {
		body := strings.TrimSuffix(claimRecovery, "}") + fmt.Sprintf(`,"workloadStep":%q%s}`, step, extra)
		return call(http.MethodPost, recoveryPath, body, key, registrationBearer)
	}
	newJournal := ids.NewID("ior")
	known := fmt.Sprintf(`,"serviceAccountId":%q,"serviceAccountOperationId":%q`, workload.ServiceAccountID, workload.ServiceAccountOperationID)
	stepRequest("unexpected", "", winner).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	stepRequest("issuance", known, winner).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	stepRequest("federation", fmt.Sprintf(`,"serviceAccountId":%q`, workload.ServiceAccountID), winner).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	for _, mode := range []string{"missing", "unexpected-issue", "revoke"} {
		observeMode = mode
		res := stepRequest("federation", "", winner)
		if mode == "revoke" {
			res.fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
			registrationRevoked = false
		} else {
			res.fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		}
	}
	observeMode = ""
	stepRequest("federation", strings.Replace(known, workload.ServiceAccountID, ids.NewID("sva"), 1), winner).
		fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
	var won, replayed, lost, issued ioriv1.RegistrationRecovery
	stepRequest("federation", "", newJournal).decode(t, &won)
	observeMode = "known"
	stepRequest("federation", known, newJournal).decode(t, &replayed)
	stepRequest("federation", known, winner).decode(t, &lost)
	observeMode = ""
	stepRequest("issuance", "", winner).decode(t, &issued)
	if !won.GetWorkloadClaimed() || !proto.Equal(&won, &replayed) || lost.WorkloadClaimed == nil || lost.GetWorkloadClaimed() ||
		!proto.Equal(won.WorkloadObservation, lost.WorkloadObservation) || won.WorkloadObservation.GetServiceAccountId() != workload.ServiceAccountID ||
		won.WorkloadObservation.GetServiceAccountOperationId() != workload.ServiceAccountOperationID || won.WorkloadObservation.ClientId != nil ||
		issued.WorkloadClaimed == nil || issued.GetWorkloadClaimed() || issued.WorkloadObservation.GetClientId() != workload.ClientID ||
		issued.WorkloadObservation.GetKanameOperationId() != workload.KanameOperationID {
		t.Fatal("lost reply changed the original ticket or broadened the journal grant")
	}
	auth.actor.Level, auth.actor.AccountID = 1, actor.AccountID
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

func testClaimProtection(t *testing.T,
	call func(string, string, string, string, string, ...func(*http.Request)) httpResult,
	auth *workloadEnrollmentAuthority, repo *workloadRecoveryRepository, path, read, claim, credential string,
	pin registrationrecovery.Profile, audience string, registrationRevoked *bool,
) {
	t.Helper()
	request := func(body, bearer string) httpResult {
		return call(http.MethodPost, path, body, ids.NewID("ior"), bearer)
	}

	// A read uses only the original main session. Even an explicit false
	// marker cannot turn claim headers or coordinates into a read.
	var stages ioriv1.RegistrationRecovery
	call(http.MethodPost, path, read, "", "").decode(t, &stages)
	if stages.GetApplication() == nil || stages.GetEnvironment() == nil || stages.WorkloadClaimed != nil {
		t.Fatal("ACR1 read did not return only the confirmed stages")
	}
	for _, body := range []string{read, strings.TrimSuffix(read, "}") + `,"claimWorkload":false}`} {
		call(http.MethodPost, path, body, "", credential).fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
		call(http.MethodPost, path, body, ids.NewID("ior"), "").fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")
	}
	call(http.MethodPost, path, strings.Replace(claim, `"claimWorkload":true`, `"claimWorkload":false`, 1), "", "").
		fail(t, 400, codes.InvalidArgument, "BAD_REQUEST")

	response := request(claim, credential)
	if response.status != http.StatusUnauthorized ||
		response.header.Get("WWW-Authenticate") != `Bearer error="insufficient_user_authentication", acr_values="2"` {
		t.Fatalf("primary ACR1 did not receive the ACR2 challenge: %d %s", response.status, response.body)
	}
	auth.actor.Level = 2
	for _, bearer := range []string{"", "unrecognized", "primary-token", "foreign-registration", "delegated-registration", "acr1-registration", "expired-registration"} {
		request(claim, bearer).fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	}
	call(http.MethodPost, path, claim, ids.NewID("ior"), credential, func(r *http.Request) {
		r.Header.Add(wirejson.RegistrationAuthorizationHeader, "Bearer "+credential)
	}).fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	for _, bearer := range []string{"different-registration-client", "different-registration-account", "different-registration-audience"} {
		request(claim, bearer).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	}
	for _, original := range []string{pin.APIOrigin, pin.PrimaryPortalOrigin, pin.RegistrationPortalOrigin, pin.ClusterID, audience, pin.WorkloadTrustDigest} {
		changed := strings.Replace(claim, original, "https://different.invalid", 1)
		request(changed, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	}

	auth.actor.DirectAudience = "different-primary-audience"
	request(claim, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.DirectAudience = ""
	request(claim, credential).fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	auth.actor.DirectAudience = pin.PrimaryAudience
	auth.actor.ClientID = "different-primary-client"
	request(claim, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.ClientID = pin.PrimaryClientID
	auth.actor.AccountID = ids.NewID("acc")
	request(claim, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.actor.AccountID = auth.account

	auth.denied = true
	repo.onReceipt = func() { t.Error("lost parent access before loading the full receipt") }
	call(http.MethodPost, path, read, "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	request(claim, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	repo.onReceipt = nil
	auth.denied = false

	auth.onRegistryCheck = func(query service.RegistrationQuery) {
		if query.Object == "iori_environment:"+auth.environment {
			auth.denied = true
		}
	}
	call(http.MethodPost, path, read, "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.onRegistryCheck = nil
	auth.denied = false
	repo.afterWAL = func() { auth.denied = true }
	call(http.MethodPost, path, read, "", "").fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	auth.denied = false
	request(claim, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
	repo.afterWAL = nil
	auth.denied = false

	// The second Application registry read belongs to the final enrollment
	// authorization, after both confirmation stages have been read back.
	onEnrollmentRead := func(onCheck func()) {
		appChecks := 0
		auth.onRegistryCheck = func(query service.RegistrationQuery) {
			if query.Object == "iori_application:"+auth.application {
				appChecks++
				if appChecks == 2 {
					onCheck()
				}
			}
		}
	}
	for _, relation := range []string{"v_confirmapplicationregistration", "v_readapplication", "v_readenvironment"} {
		onEnrollmentRead(func() { auth.deniedRelation = relation })
		request(claim, credential).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		auth.deniedRelation = ""
	}
	onEnrollmentRead(func() { *registrationRevoked = true })
	request(claim, credential).fail(t, 401, codes.Unauthenticated, "AUTHN_REQUIRED")
	auth.onRegistryCheck = nil
	*registrationRevoked = false
}

type workloadRecoveryRepository struct {
	*store.Store
	onReceipt func()
	afterWAL  func()
}

func (r *workloadRecoveryRepository) GetReceipt(ctx context.Context, id string) (*store.Receipt, error) {
	if r.onReceipt != nil {
		r.onReceipt()
	}
	return r.Store.GetReceipt(ctx, id)
}

func (r *workloadRecoveryRepository) ReadNativeRegistrationConfirmation(ctx context.Context, rpc, owner string, row store.Registration) (*store.Receipt, error) {
	receipt, err := r.Store.ReadNativeRegistrationConfirmation(ctx, rpc, owner, row)
	if r.afterWAL != nil {
		r.afterWAL()
	}
	return receipt, err
}

type workloadEnrollmentAuthority struct {
	*confirmationAuthority
	actor           access.Actor
	account         string
	project         string
	application     string
	environment     string
	version         time.Time
	denied          bool
	deniedRelation  string
	onRegistryCheck func(service.RegistrationQuery)
}

func (a *workloadEnrollmentAuthority) Authenticate(_ context.Context, token string) (access.Actor, error) {
	if token != "primary-token" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return a.actor, nil
}

func (a *workloadEnrollmentAuthority) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	return service.ProjectReference{AccountID: a.account, ProjectID: a.project}, id == a.project, nil
}

func (a *workloadEnrollmentAuthority) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	return address == (store.Address{AccountID: a.account, ProjectID: a.project, ApplicationID: a.application}), nil
}

func (a *workloadEnrollmentAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	allowed := object == "project:"+a.project && (relation == "viewer" || relation == "editor" || relation == "admin") ||
		object == "iori_application:"+a.application && (relation == "v_confirmapplicationregistration" || relation == "v_confirmenvironmentregistration" || relation == "v_readapplication") ||
		object == "iori_environment:"+a.environment && relation == "v_readenvironment"
	return !a.denied && relation != a.deniedRelation && actor.SubjectID == a.actor.SubjectID && allowed, nil
}

func (a *workloadEnrollmentAuthority) CheckRegistration(_ context.Context, query service.RegistrationQuery) (service.RegistrationSnapshot, error) {
	if (query.Object != "iori_application:"+a.application && query.Object != "iori_environment:"+a.environment) || query.SourceVersion != a.version.Format(time.RFC3339Nano) ||
		query.ExpectedNativeCreator != a.actor.SubjectID {
		return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
	}
	if a.onRegistryCheck != nil {
		a.onRegistryCheck(query)
	}
	return service.RegistrationSnapshot{RegistrationQuery: query, Outcome: service.RegistrationConfirmed,
		ObservedAt: time.Now().UTC(), NativeCreatorMatched: true}, nil
}
