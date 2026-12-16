// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	confirmationToken            = "w2-test-provisioner"
	confirmationSecondToken      = "w2-test-provisioner-second-session"
	confirmationOtherClientToken = "w2-test-native-other-client"
	confirmationSubject          = "service_account:w2-provisioner"
	confirmationClient           = "w2-provisioner-client"
	confirmationCreator          = "user:dl01"
	confirmationProfile          = "w2-fixture"
	confirmationCatalog          = "catalog-fixture-1"
	confirmationModel            = "rev-1"
	confirmationModelDigest      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	confirmationAudience         = "iori-w2-test"
	confirmationIssuer           = "w2-test-attester"
	confirmationKeyID            = "w2-test-key"
	confirmationOtherProject     = "prj-00000000000000002"
)

type fixtureRegistrationState int32

const (
	registrationPresent fixtureRegistrationState = iota
	registrationMissing
	registrationUnavailable
	registrationWrongSource
	registrationWrongModel
	registrationStaleObservation
	registrationUnknownOutcome
	registrationIncompleteSnapshot
	registrationIncompleteAncestors
	registrationUnmatchedNativeCreator
)

type confirmationAuthority struct {
	*testAuthorities
	target          atomic.Pointer[confirmationTarget]
	epoch           atomic.Int64
	appRegistration atomic.Int32
	envRegistration atomic.Int32
	revokeEditor    atomic.Bool
	revokeReserver  atomic.Bool
	reserverGate    atomic.Pointer[confirmationReserverGate]
	revokeAppAction atomic.Bool
	revokeEnvAction atomic.Bool
	revokeAppOnRead atomic.Bool
	native          bool
}

type confirmationTarget struct {
	app, env             store.Address
	createdAt            time.Time
	nativeApp, nativeEnv time.Time
}

type confirmationReserverGate struct {
	entered, release chan struct{}
	err              error
}

func (a *confirmationAuthority) now() time.Time {
	return time.Unix(a.epoch.Load(), 0).UTC()
}

func (a *confirmationAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	if bearer == confirmationToken || bearer == confirmationSecondToken {
		return access.Actor{
			SubjectID: confirmationSubject, ClientID: confirmationClient, AccountID: fixtureAccount,
			ExpiresAt: time.Now().Add(time.Minute),
		}, nil
	}
	if bearer == confirmationOtherClientToken {
		actor, err := a.testAuthorities.Authenticate(ctx, fixtureToken)
		actor.ClientID = "w2-other-client"
		return actor, err
	}
	return a.testAuthorities.Authenticate(ctx, bearer)
}

func (a *confirmationAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor.SubjectID == confirmationCreator && object == "project:"+fixtureProject {
		return relation == "viewer" || ((relation == "editor" || (a.native && relation == "admin")) && !a.revokeEditor.Load()), nil
	}
	target := a.target.Load()
	if target != nil && actor.SubjectID == confirmationCreator && object == "iori_environment:"+target.env.EnvironmentID {
		return relation == "v_readaudit", nil
	}
	if target != nil && actor.SubjectID == confirmationCreator && object == "iori_application:"+target.app.ApplicationID {
		if a.native {
			switch relation {
			case "v_confirmapplicationregistration":
				return !a.revokeAppAction.Load(), nil
			case "v_confirmenvironmentregistration":
				return !a.revokeEnvAction.Load(), nil
			}
		}
		return relation == "v_readapplication" || (relation == "v_reserveenvironment" && !a.revokeReserver.Load()), nil
	}
	if actor.SubjectID != confirmationSubject || actor.ClientID != confirmationClient ||
		target == nil || object != "iori_application:"+target.app.ApplicationID {
		return false, nil
	}
	switch relation {
	case "v_confirmapplicationregistration":
		return !a.revokeAppAction.Load(), nil
	case "v_confirmenvironmentregistration":
		return !a.revokeEnvAction.Load(), nil
	default:
		return false, nil
	}
}

func (a *confirmationAuthority) Confirmed(ctx context.Context, address store.Address) (bool, error) {
	target := a.target.Load()
	if target == nil || address != target.env {
		return a.testAuthorities.Confirmed(ctx, address)
	}
	app := fixtureRegistrationState(a.appRegistration.Load())
	env := fixtureRegistrationState(a.envRegistration.Load())
	if app == registrationUnavailable || env == registrationUnavailable {
		return false, access.ErrUnavailable
	}
	return app == registrationPresent && env == registrationPresent, nil
}

func (a *confirmationAuthority) ResolveProject(_ context.Context, id string) (service.ProjectReference, bool, error) {
	if id != fixtureProject {
		return service.ProjectReference{}, false, nil
	}
	return service.ProjectReference{AccountID: fixtureAccount, ProjectID: id}, true, nil
}

func (a *confirmationAuthority) ApplicationConfirmed(_ context.Context, address store.Address) (bool, error) {
	target := a.target.Load()
	if target == nil || address != target.app {
		return false, nil
	}
	switch fixtureRegistrationState(a.appRegistration.Load()) {
	case registrationUnavailable:
		return false, access.ErrUnavailable
	case registrationMissing:
		return false, nil
	default:
		return true, nil
	}
}

func (a *confirmationAuthority) CheckProjectEditor(_ context.Context, provisioner access.Actor, creatorSubjectID, projectID string) (bool, error) {
	return provisioner.SubjectID == confirmationSubject && provisioner.ClientID == confirmationClient &&
		creatorSubjectID == confirmationCreator && projectID == fixtureProject && !a.revokeEditor.Load(), nil
}

func (a *confirmationAuthority) CheckEnvironmentReserver(ctx context.Context, provisioner access.Actor, creatorSubjectID, applicationID string) (bool, error) {
	target := a.target.Load()
	if target == nil || applicationID != target.app.ApplicationID || creatorSubjectID != confirmationCreator ||
		provisioner.SubjectID != confirmationSubject || provisioner.ClientID != confirmationClient {
		return false, nil
	}
	if gate := a.reserverGate.Swap(nil); gate != nil {
		close(gate.entered)
		select {
		case <-gate.release:
			return false, gate.err
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return !a.revokeReserver.Load(), nil
}

func (a *confirmationAuthority) CheckRegistration(_ context.Context, query service.RegistrationQuery) (service.RegistrationSnapshot, error) {
	target := a.target.Load()
	var snapshot service.RegistrationSnapshot
	if target == nil || query.ModelRevision != confirmationModel || query.ModelDigest != confirmationModelDigest {
		return snapshot, nil
	}
	expected := target.createdAt.UTC().Truncate(time.Second)
	if a.native {
		expected = target.nativeApp
		if query.Address == target.env {
			expected = target.nativeEnv
		}
		if query.ExpectedNativeCreator != confirmationCreator || query.SourceVersion != expected.Format(time.RFC3339Nano) {
			return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
		}
	} else if query.SourceVersion != expected.Format(time.RFC3339Nano) {
		return snapshot, nil
	}
	var state fixtureRegistrationState
	switch query.Address {
	case target.app:
		state = fixtureRegistrationState(a.appRegistration.Load())
		if query.Object != "iori_application:"+target.app.ApplicationID || !slices.Equal(query.Ancestors,
			[]string{"project:" + fixtureProject, "account:" + fixtureAccount}) {
			return snapshot, nil
		}
	case target.env:
		state = fixtureRegistrationState(a.envRegistration.Load())
		if query.Object != "iori_environment:"+target.env.EnvironmentID || !slices.Equal(query.Ancestors,
			[]string{"iori_application:" + target.app.ApplicationID, "project:" + fixtureProject, "account:" + fixtureAccount}) {
			return snapshot, nil
		}
		if parentState := fixtureRegistrationState(a.appRegistration.Load()); parentState != registrationPresent {
			state = parentState
		}
	default:
		return snapshot, nil
	}
	if state == registrationUnavailable {
		return snapshot, access.ErrUnavailable
	}
	if state == registrationMissing {
		return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
	}
	snapshot = service.RegistrationSnapshot{RegistrationQuery: query, Outcome: service.RegistrationConfirmed, ObservedAt: a.now()}
	snapshot.NativeCreatorMatched = a.native && state != registrationUnmatchedNativeCreator
	switch state {
	case registrationWrongSource:
		snapshot.SourceVersion = target.createdAt.Add(-time.Second).UTC().Truncate(time.Second).Format(time.RFC3339)
	case registrationWrongModel:
		snapshot.ModelRevision = "previous-model"
	case registrationStaleObservation:
		snapshot.ObservedAt = snapshot.ObservedAt.Add(-time.Second)
	case registrationUnknownOutcome:
		return service.RegistrationSnapshot{}, nil
	case registrationIncompleteSnapshot:
		snapshot.SourceVersion = ""
	case registrationIncompleteAncestors:
		snapshot.Ancestors = snapshot.Ancestors[:1]
	}
	if query.Address == target.app && a.revokeAppOnRead.Swap(false) {
		a.revokeAppAction.Store(true)
	}
	return snapshot, nil
}

func TestW2ConfirmRegistration(t *testing.T) {
	testW2ConfirmRegistration(t, false, false)
}

func TestW2LiveProjectConfirmRegistration(t *testing.T) {
	testW2ConfirmRegistration(t, true, false)
}

func TestW2NativeConfirmRegistration(t *testing.T) {
	testW2ConfirmRegistration(t, false, true)
}

func testW2ConfirmRegistration(t *testing.T, liveProject, native bool) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh to start the isolated PostgreSQL confirmation fixture")
	}
	ctx := t.Context()
	database, runtimeRole := "iori_w2_confirmation_test", "iori_w2_confirm_runtime"
	if liveProject {
		database, runtimeRole = "iori_w2_live_registration_test", "iori_w2_live_registration_runtime"
	}
	if native {
		database, runtimeRole = "iori_w2_native_registration_test", "iori_w2_native_registration_runtime"
	}
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, "CREATE ROLE "+runtimeRole+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	mustExec(t, admin, "GRANT iori_runtime TO "+runtimeRole)
	base := new(testAuthorities)
	authorities := &confirmationAuthority{testAuthorities: base, native: native}
	authorities.epoch.Store(time.Now().Unix())
	repo, err := store.New(testPoolInDB(t, socket, runtimeRole, database), base)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := service.NewPreconditionKeys("w2-confirm", map[string][]byte{"w2-confirm": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authorities, authorities, testManifest{base}, keys,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authorities)
	if err != nil {
		t.Fatal(err)
	}
	signing := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	trustedKey := regproof.TrustedKey{
		Issuer: confirmationIssuer, KeyID: confirmationKeyID, PublicKey: signing.Public().(ed25519.PublicKey),
		Scopes: []regproof.Scope{
			{Kind: regproof.Application, AccountID: fixtureAccount, ProjectID: fixtureProject, ProvisionerProfile: confirmationProfile},
			{Kind: regproof.Application, AccountID: fixtureAccount, ProjectID: confirmationOtherProject, ProvisionerProfile: confirmationProfile},
			{Kind: regproof.Environment, AccountID: fixtureAccount, ProjectID: fixtureProject, ProvisionerProfile: confirmationProfile},
		},
	}
	if liveProject {
		trustedKey.Scopes = nil
		trustedKey.LiveProject = &regproof.LiveProjectTrust{
			ProvisionerProfile: confirmationProfile,
			Kinds:              []regproof.Kind{regproof.Application, regproof.Environment},
		}
	}
	confirmation := service.ConfirmationConfig{
		Registry: authorities, NativeOnly: native,
		CatalogRevision: confirmationCatalog, ModelRevision: confirmationModel, ModelDigest: confirmationModelDigest,
		Now: authorities.now,
	}
	if !native {
		confirmation.Proofs, err = regproof.NewVerifier(confirmationAudience, []regproof.TrustedKey{trustedKey})
		if err != nil {
			t.Fatal(err)
		}
		confirmation.Initiators = authorities
		confirmation.Provisioners = []service.ProvisionerProfile{{
			SubjectID: confirmationSubject, ClientID: confirmationClient, Name: confirmationProfile,
		}}
	}
	if liveProject {
		for _, profiles := range [][]service.ProvisionerProfile{
			{{SubjectID: confirmationSubject, ClientID: confirmationClient, Name: "other-profile"}},
			{
				confirmation.Provisioners[0],
				{SubjectID: confirmationSubject, ClientID: "other-client", Name: confirmationProfile},
			},
		} {
			misconfigured := confirmation
			misconfigured.Provisioners = profiles
			if _, err := svc.WithConfirmation(misconfigured); err == nil {
				t.Fatal("live Project signer must bind exactly one installed subject and client")
			}
		}
	}
	svc, err = svc.WithConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	auditCursors, err := service.NewCursorKeys("audit", map[string][]byte{"audit": bytes.Repeat([]byte{0x44}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAudit(repo, auditCursors)
	if err != nil {
		t.Fatal(err)
	}
	request := serveHTTP(t, svc, authorities)

	applicationOp := new(operation.Operation)
	reserveRequestID := request(ctx, http.MethodPost, "/iori/v1/applications",
		fmt.Sprintf(`{"projectId":%q,"name":"w2-confirm","initialEnvironmentName":"staging"}`, fixtureProject),
		"w2-confirm-reserve", fixtureToken).decode(t, applicationOp)
	reservation := new(ioriv1.ApplicationReservationReceipt)
	if !applicationOp.GetDone() || applicationOp.GetResponse().UnmarshalTo(reservation) != nil {
		t.Fatalf("invalid application reservation: %v", applicationOp)
	}
	target := &confirmationTarget{
		app: store.Address{AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: reservation.GetApplication().GetApplicationId()},
		env: store.Address{
			AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: reservation.GetInitialEnvironment().GetApplicationId(),
			EnvironmentID: reservation.GetInitialEnvironment().GetEnvironmentId(),
		},
		createdAt: reservation.GetCommittedAt().AsTime(),
	}
	if native {
		base := target.createdAt.UTC().Truncate(time.Second)
		target.nativeApp = base.Add(123456 * time.Microsecond)
		target.nativeEnv = base.Add(234567 * time.Microsecond)
	}
	authorities.target.Store(target)
	assertConfirmationState(t, admin, target, false, false, 1)
	auditPath := "/iori/v1/environments/" + target.env.EnvironmentID + "/auditEvents"
	request(ctx, http.MethodGet, auditPath, "", "", fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")

	appPath := "/iori/v1/applications/" + target.app.ApplicationID + ":confirmRegistration"
	envPath := "/iori/v1/environments/" + target.env.EnvironmentID + ":confirmRegistration"
	const appKey = "w2-confirm-app-key"
	const envKey = "w2-confirm-env-key"
	if native {
		send := func(path string, version time.Time, key, token string) httpResult {
			return request(ctx, http.MethodPost, path,
				fmt.Sprintf(`{"kanameSourceVersion":%q}`, version.Format(time.RFC3339Nano)), key, token)
		}
		proof := signRegistration(t, signing, target.app, target.createdAt, authorities.now(), uuid.NewString())
		request(ctx, http.MethodPost, appPath,
			fmt.Sprintf(`{"catalogRevision":%q,"registrationProof":%q}`, confirmationCatalog, proof),
			appKey, confirmationToken).fail(t, 400, codes.InvalidArgument, "EVIDENCE_INVALID")
		send(envPath, target.nativeEnv, envKey, fixtureToken).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		send(appPath, target.nativeApp, appKey, confirmationToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		send(appPath, target.nativeApp, appKey, confirmationOtherClientToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.revokeEditor.Store(true)
		send(appPath, target.nativeApp, appKey, fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.revokeEditor.Store(false)
		for _, state := range []fixtureRegistrationState{registrationUnavailable, registrationUnmatchedNativeCreator} {
			authorities.appRegistration.Store(int32(state))
			send(appPath, target.nativeApp, appKey, fixtureToken).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		}
		authorities.appRegistration.Store(int32(registrationPresent))
		send(appPath, target.nativeApp.Add(time.Microsecond), appKey, fixtureToken).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		authorities.revokeAppOnRead.Store(true)
		send(appPath, target.nativeApp, appKey, fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.revokeAppAction.Store(false)
		assertConfirmationState(t, admin, target, false, false, 1)

		app, replay := new(operation.Operation), new(operation.Operation)
		send(appPath, target.nativeApp, appKey, fixtureToken).decode(t, app)
		send(appPath, target.nativeApp, appKey, fixtureToken).decode(t, replay)
		if !app.GetDone() || !proto.Equal(app, replay) {
			t.Fatalf("changed native confirmation receipt on replay: %v vs %v", app, replay)
		}
		operationPath := "/operations/" + app.GetId()
		get := new(operation.Operation)
		request(ctx, http.MethodGet, operationPath, "", "", fixtureToken).decode(t, get)
		if !proto.Equal(app, get) {
			t.Fatalf("native confirmation operation read changed receipt: %v vs %v", app, get)
		}
		authorities.revokeAppAction.Store(true)
		request(ctx, http.MethodGet, operationPath, "", "", fixtureToken).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		authorities.revokeAppAction.Store(false)
		env := new(operation.Operation)
		send(envPath, target.nativeEnv, envKey, fixtureToken).decode(t, env)
		if !env.GetDone() {
			t.Fatal("native Environment confirmation did not commit")
		}
		for _, item := range []struct {
			rpc, id string
			want    time.Time
		}{
			{store.ConfirmApplicationRPC, target.app.ApplicationID, target.nativeApp},
			{store.ConfirmEnvironmentRPC, target.env.EnvironmentID, target.nativeEnv},
		} {
			got, err := repo.GetRegistration(ctx, item.rpc, item.id)
			if err != nil || !got.Confirmed || !got.NativeSourceVersion.Equal(item.want) {
				t.Fatalf("confirmed registration = %+v, %v, want exact version %s", got, err, item.want)
			}
		}
		var catalog []store.Environment
		err := repo.ScanEnvironments(ctx, target.app, store.CatalogQuery{Limit: 2}, func(batch []store.Environment) (bool, error) {
			catalog = append(catalog, batch...)
			return false, nil
		})
		if err != nil || len(catalog) != 1 || catalog[0].Address != target.env || !catalog[0].Confirmed ||
			!catalog[0].NativeSourceVersion.Equal(target.nativeEnv) {
			t.Fatalf("expected the confirmed environment and its original Kaname version, rows=%d, err=%v", len(catalog), err)
		}
		return
	}
	appJTI, envJTI := uuid.NewString(), uuid.NewString()
	proofTime := authorities.now()
	appProof := signRegistration(t, signing, target.app, target.createdAt, proofTime, appJTI)
	envProof := signRegistration(t, signing, target.env, target.createdAt, proofTime, envJTI)
	crossProject := target.app
	crossProject.ProjectID = confirmationOtherProject
	crossProjectProof := signRegistration(t, signing, crossProject, target.createdAt, proofTime, appJTI)
	sendConfirmation := func(ctx context.Context, path, proof, key, token string) httpResult {
		return request(ctx, http.MethodPost, path,
			fmt.Sprintf(`{"catalogRevision":%q,"registrationProof":%q}`, confirmationCatalog, proof), key, token)
	}
	confirm := func(t *testing.T, path, proof, key string) httpResult {
		t.Helper()
		return sendConfirmation(t.Context(), path, proof, key, confirmationToken)
	}

	t.Run("pending_application_blocks_environment", func(t *testing.T) {
		confirm(t, envPath, envProof, envKey).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		assertConfirmationState(t, admin, target, false, false, 1)
	})
	t.Run("malformed_or_cross_project_proof", func(t *testing.T) {
		for _, proof := range []string{"malformed.proof.signature", crossProjectProof} {
			failure := confirm(t, appPath, proof, appKey)
			failure.fail(t, 400, codes.InvalidArgument, "EVIDENCE_INVALID")
			if bytes.Contains(failure.body, []byte(proof)) {
				t.Fatal("confirmation error exposed the registration proof")
			}
			assertConfirmationState(t, admin, target, false, false, 1)
		}
	})
	t.Run("current_application_registration_required", func(t *testing.T) {
		defer authorities.appRegistration.Store(int32(registrationPresent))
		authorities.appRegistration.Store(int32(registrationMissing))
		confirm(t, appPath, appProof, appKey).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		assertConfirmationState(t, admin, target, false, false, 1)
		authorities.appRegistration.Store(int32(registrationUnavailable))
		confirm(t, appPath, appProof, appKey).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		assertConfirmationState(t, admin, target, false, false, 1)
		authorities.appRegistration.Store(int32(registrationWrongSource))
		confirm(t, appPath, appProof, appKey).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		for _, state := range []fixtureRegistrationState{registrationWrongModel, registrationStaleObservation, registrationUnknownOutcome, registrationIncompleteSnapshot, registrationIncompleteAncestors} {
			authorities.appRegistration.Store(int32(state))
			confirm(t, appPath, appProof, appKey).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		}
		assertConfirmationState(t, admin, target, false, false, 1)
	})
	t.Run("original_application_creator_must_still_be_editor", func(t *testing.T) {
		authorities.revokeEditor.Store(true)
		defer authorities.revokeEditor.Store(false)
		confirm(t, appPath, appProof, appKey).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		assertConfirmationState(t, admin, target, false, false, 1)
	})
	if liveProject {
		t.Run("live_registration_requires_current_caller_after_native_read", func(t *testing.T) {
			authorities.revokeAppOnRead.Store(true)
			defer authorities.revokeAppAction.Store(false)
			confirm(t, appPath, appProof, appKey).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
			assertConfirmationState(t, admin, target, false, false, 1)
		})
	}

	firstApp := confirm(t, appPath, appProof, appKey)
	appOp := decodeConfirmation(t, firstApp, target.app)
	freshApp := new(operation.Operation)
	request(ctx, http.MethodGet, "/operations/"+appOp.GetId(), "", "", confirmationToken).decode(t, freshApp)
	if !proto.Equal(appOp, freshApp) {
		t.Fatalf("fresh Operation.Get did not return App confirmation receipt: %v", freshApp)
	}
	assertConfirmationState(t, admin, target, true, false, 2)

	t.Run("initial_environment_requires_original_project_editor", func(t *testing.T) {
		authorities.revokeEditor.Store(true)
		defer authorities.revokeEditor.Store(false)
		confirm(t, envPath, envProof, envKey).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		assertConfirmationState(t, admin, target, true, false, 2)
	})
	t.Run("current_environment_registration_required", func(t *testing.T) {
		defer authorities.envRegistration.Store(int32(registrationPresent))
		authorities.envRegistration.Store(int32(registrationMissing))
		confirm(t, envPath, envProof, envKey).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		assertConfirmationState(t, admin, target, true, false, 2)
		authorities.envRegistration.Store(int32(registrationUnavailable))
		confirm(t, envPath, envProof, envKey).fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		assertConfirmationState(t, admin, target, true, false, 2)
	})
	t.Run("proof_id_cannot_be_rebound_to_environment", func(t *testing.T) {
		rebound := signRegistration(t, signing, target.env, target.createdAt, proofTime, appJTI)
		confirm(t, envPath, rebound, envKey).fail(t, 400, codes.InvalidArgument, "EVIDENCE_INVALID")
		assertConfirmationState(t, admin, target, true, false, 2)
	})

	firstEnv := confirm(t, envPath, envProof, envKey)
	envOp := decodeConfirmation(t, firstEnv, target.env)
	freshEnv := new(operation.Operation)
	request(ctx, http.MethodGet, "/operations/"+envOp.GetId(), "", "", confirmationToken).decode(t, freshEnv)
	if !proto.Equal(envOp, freshEnv) || appOp.GetId() == envOp.GetId() {
		t.Fatalf("fresh Operation.Get did not return distinct Env confirmation receipt: %v", freshEnv)
	}
	assertConfirmationState(t, admin, target, true, true, 3)
	t.Run("environment_audit_keeps_reservation_and_environment_confirmation", func(t *testing.T) {
		page := new(ioriv1.ListAuditEventsResponse)
		raw := request(t.Context(), http.MethodGet, auditPath, "", "", fixtureToken)
		raw.decode(t, page)
		want := map[string]struct{ request, action, outcome, actor string }{
			applicationOp.GetId(): {reserveRequestID, "CreateApplication", "reserved", "dl01"},
			envOp.GetId():         {firstEnv.header.Get("X-Request-Id"), "ConfirmEnvironmentRegistration", "confirmed", "w2-provisioner"},
		}
		for _, event := range page.GetAuditEvents() {
			predicted, ok := want[event.GetOperationId()]
			if !ok || event.GetRequestId() != predicted.request || event.GetAction() != predicted.action || event.GetOutcome() != predicted.outcome ||
				event.GetSubjectId() != predicted.actor || event.GetAddress().GetEnvironmentId() != target.env.EnvironmentID ||
				event.Revision != nil || event.AssignmentGeneration != nil {
				t.Fatalf("unexpected reservation or confirmation audit projection: %v", event)
			}
			delete(want, event.GetOperationId())
		}
		if len(want) != 0 || page.NextPageToken != nil || bytes.Contains(raw.body, []byte(envProof)) {
			t.Fatalf("environment audit is incomplete or contains private proof: %v", page)
		}
	})

	t.Run("expired_proof_recovers_original_receipt_with_current_access", func(t *testing.T) {
		authorities.epoch.Store(proofTime.Add(time.Minute).Unix())
		for _, confirmation := range []struct {
			kind             string
			path, key, proof string
			original         httpResult
			op               *operation.Operation
			revoke           *atomic.Bool
			registration     *atomic.Int32
		}{
			{"application", appPath, appKey, appProof, firstApp, appOp, &authorities.revokeAppAction, &authorities.appRegistration},
			{"environment", envPath, envKey, envProof, firstEnv, envOp, &authorities.revokeEnvAction, &authorities.envRegistration},
		} {
			t.Run(confirmation.kind, func(t *testing.T) {
				if confirmation.kind == "environment" {
					authorities.revokeEditor.Store(true)
					defer authorities.revokeEditor.Store(false)
				}
				defer confirmation.revoke.Store(false)
				defer confirmation.registration.Store(int32(registrationPresent))
				as := func(bearer string) func(method, path string) httpResult {
					return func(method, path string) httpResult {
						return request(t.Context(), method, path, "", "", bearer)
					}
				}
				replay := new(operation.Operation)
				result := confirm(t, confirmation.path, confirmation.proof, confirmation.key)
				result.decode(t, replay)
				if !bytes.Equal(confirmation.original.body, result.body) || !proto.Equal(confirmation.op, replay) ||
					result.header.Get("X-Request-Id") == confirmation.original.header.Get("X-Request-Id") {
					t.Fatalf("confirmation replay must recover the original receipt: %v", replay)
				}
				assertPublicTerminalOperation(t, as(confirmationToken), confirmation.op)
				assertPublicHiddenOperation(t, as(fixtureToken), confirmation.op.GetId())
				confirmation.revoke.Store(true)
				assertPublicHiddenOperation(t, as(confirmationToken), confirmation.op.GetId())
				confirm(t, confirmation.path, confirmation.proof, confirmation.key).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
				confirmation.revoke.Store(false)
				confirmation.registration.Store(int32(registrationMissing))
				assertPublicHiddenOperation(t, as(confirmationToken), confirmation.op.GetId())
				confirm(t, confirmation.path, confirmation.proof, confirmation.key).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
				confirmation.registration.Store(int32(registrationPresent))
				confirm(t, confirmation.path, confirmation.proof, confirmation.key+"-new").fail(t, 400, codes.InvalidArgument, "EVIDENCE_INVALID")
				confirm(t, confirmation.path, "changed.proof.signature", confirmation.key).fail(t, 409, codes.Aborted, "IDEMPOTENCY_CONFLICT")
			})
		}
		t.Run("environment_parent_registration_withdrawn", func(t *testing.T) {
			authorities.appRegistration.Store(int32(registrationMissing))
			defer authorities.appRegistration.Store(int32(registrationPresent))
			request(t.Context(), http.MethodGet, "/operations/"+envOp.GetId(), "", "", confirmationToken).
				fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
			request(t.Context(), http.MethodGet, auditPath, "", "", fixtureToken).
				fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
			confirm(t, envPath, envProof, envKey).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		})
		assertConfirmationState(t, admin, target, true, true, 3)
	})

	reserveAdditional := func(t *testing.T, name string) (store.Address, time.Time, string) {
		t.Helper()
		reserved := new(operation.Operation)
		request(t.Context(), http.MethodPost, "/iori/v1/environments",
			fmt.Sprintf(`{"applicationId":%q,"name":%q}`, target.app.ApplicationID, name),
			"w2-confirm-reserve-"+name, fixtureToken).decode(t, reserved)
		reservation := new(ioriv1.EnvironmentReservationReceipt)
		if !reserved.GetDone() || reserved.GetResponse().UnmarshalTo(reservation) != nil {
			t.Fatalf("invalid Environment reservation: %v", reserved)
		}
		address := target.env
		address.EnvironmentID = reservation.GetEnvironment().GetEnvironmentId()
		createdAt := reservation.GetCommittedAt().AsTime()
		authorities.target.Store(&confirmationTarget{app: target.app, env: address, createdAt: createdAt})
		t.Cleanup(func() { authorities.target.Store(target) })
		return address, createdAt, reserved.GetId()
	}

	t.Run("additional_environment_requires_reserver_on_its_application", func(t *testing.T) {
		authorities.revokeEditor.Store(true)
		defer authorities.revokeEditor.Store(false)
		defer authorities.revokeReserver.Store(false)
		address, createdAt, reserveID := reserveAdditional(t, "additional")
		path := "/iori/v1/environments/" + address.EnvironmentID + ":confirmRegistration"
		const key = "w2-confirm-additional-env"
		proof := signRegistration(t, signing, address, createdAt, authorities.now(), uuid.NewString())
		t.Run("reservation_provenance_must_match_exact_timestamp", func(t *testing.T) {
			const update = `UPDATE iori.operation_receipts SET committed_at = $2 WHERE operation_id = $1`
			mustExec(t, admin, update, reserveID, createdAt.Add(time.Microsecond))
			defer mustExec(t, admin, update, reserveID, createdAt)
			failure := confirm(t, path, proof, key)
			failure.fail(t, 503, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
			if bytes.Contains(failure.body, []byte(reserveID)) || bytes.Contains(failure.body, []byte(confirmationCreator)) {
				t.Fatal("confirmation error exposed reservation provenance")
			}
			assertEnvironmentConfirmationState(t, admin, address, false, 1)
		})
		authorities.revokeReserver.Store(true)
		confirm(t, path, proof, key).fail(t, 404, codes.NotFound, "TARGET_NOT_FOUND")
		assertEnvironmentConfirmationState(t, admin, address, false, 1)
		authorities.revokeReserver.Store(false)
		decodeConfirmation(t, confirm(t, path, proof, key), address)
		assertEnvironmentConfirmationState(t, admin, address, true, 2)

		authorities.revokeReserver.Store(true)
		already := new(operation.Operation)
		confirm(t, path, proof, key+"-already").decode(t, already)
		receipt := new(ioriv1.RegistrationReceipt)
		if !already.GetDone() || already.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != "already_confirmed" {
			t.Fatalf("expected a receipt for an already confirmed Environment: %v", already)
		}
		assertEnvironmentConfirmationState(t, admin, address, true, 3)
	})

	t.Run("late_initiator_check_failure_survives_concurrent_confirmation", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			err       error
			status    int
			code      codes.Code
			reason    string
			challenge string
		}{
			{"revoked", access.ErrUnauthenticated, http.StatusUnauthorized, codes.Unauthenticated, "AUTHN_REQUIRED", `Bearer realm="iori", error="invalid_token"`},
			{"unavailable", access.ErrUnavailable, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE", ""},
		} {
			for _, keys := range []string{"same", "distinct"} {
				t.Run(test.name+"/"+keys, func(t *testing.T) {
					address, createdAt, _ := reserveAdditional(t, "race-"+test.name+"-"+keys)
					assertEnvironmentConfirmationState(t, admin, address, false, 1)
					path := "/iori/v1/environments/" + address.EnvironmentID + ":confirmRegistration"
					proof := signRegistration(t, signing, address, createdAt, authorities.now(), uuid.NewString())
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					gate := &confirmationReserverGate{entered: make(chan struct{}), release: make(chan struct{}), err: test.err}
					authorities.reserverGate.Store(gate)
					defer authorities.reserverGate.Store(nil)
					const firstKey = "w2-confirm-race-first"
					winnerKey := firstKey
					if keys == "distinct" {
						winnerKey = "w2-confirm-race-winner"
					}
					waiting := make(chan httpResult, 1)
					go func() { waiting <- sendConfirmation(ctx, path, proof, firstKey, confirmationToken) }()
					select {
					case <-gate.entered:
					case <-ctx.Done():
						t.Fatal("pending confirmation did not reach the initiator check")
					}
					winner := decodeConfirmation(t, sendConfirmation(ctx, path, proof, winnerKey, confirmationSecondToken), address)
					close(gate.release)
					failed := <-waiting
					failed.fail(t, test.status, test.code, test.reason)
					if failed.header.Get("WWW-Authenticate") != test.challenge || bytes.Contains(failed.body, []byte(winner.GetId())) {
						t.Fatal("late initiator check failure exposed the winning operation or returned an unexpected challenge")
					}
					assertEnvironmentConfirmationState(t, admin, address, true, 2)
				})
			}
		}
	})
}

func signRegistration(t *testing.T, signing ed25519.PrivateKey, address store.Address, createdAt, now time.Time, jti string) string {
	t.Helper()
	kind := regproof.Application
	resource := address.ApplicationID
	ancestors := []string{"project:" + address.ProjectID, "account:" + address.AccountID}
	if address.EnvironmentID != "" {
		kind = regproof.Environment
		resource = address.EnvironmentID
		ancestors = append([]string{"iori_application:" + address.ApplicationID}, ancestors...)
	}
	header := encodeConfirmationSegment(t, map[string]any{"alg": "Ed25519", "kid": confirmationKeyID, "typ": regproof.Type})
	payload := encodeConfirmationSegment(t, map[string]any{
		"sv": 1, "iss": confirmationIssuer, "aud": confirmationAudience,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": jti,
		"address": regproof.Address(address), "kind": kind, "object": "iori_" + string(kind) + ":" + resource,
		"ancestors": ancestors, "catalogRevision": confirmationCatalog,
		"sourceVersion": createdAt.UTC().Truncate(time.Second).Format(time.RFC3339), "registerResult": "ok",
	})
	input := header + "." + payload
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(signing, []byte(input)))
}

func encodeConfirmationSegment(t *testing.T, v map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(canonical)
}

func decodeConfirmation(t *testing.T, response httpResult, address store.Address) *operation.Operation {
	t.Helper()
	op := new(operation.Operation)
	response.decode(t, op)
	receipt := new(ioriv1.RegistrationReceipt)
	if !op.GetDone() || !ids.IsValid(op.GetId(), "ior") || op.GetResponse().UnmarshalTo(receipt) != nil ||
		receipt.GetResult() != "confirmed" || !receipt.GetCommittedAt().IsValid() || !proto.Equal(op.GetCreatedAt(), receipt.GetCommittedAt()) {
		t.Fatalf("invalid confirmation receipt: %v", op)
	}
	got := receipt.GetAddress()
	if got.GetAccountId() != address.AccountID || got.GetProjectId() != address.ProjectID ||
		got.GetApplicationId() != address.ApplicationID || got.GetEnvironmentId() != address.EnvironmentID {
		t.Fatalf("confirmation receipt returned a different target: %v", got)
	}
	return op
}

func assertConfirmationState(t *testing.T, db *pgxpool.Pool, target *confirmationTarget, wantApp, wantEnv bool, wantMutations int) {
	t.Helper()
	var app, env bool
	var receipts, audits, environments, proofs int
	err := db.QueryRow(t.Context(), `SELECT a.confirmed, e.confirmed,
		(SELECT count(*) FROM iori.operation_receipts r WHERE r.application_id = a.application_id),
		(SELECT count(*) FROM iori.audit_events v WHERE v.application_id = a.application_id),
		(SELECT count(*) FROM iori.environments n WHERE n.application_id = a.application_id),
		(SELECT count(*) FROM iori.registration_proofs p WHERE p.issuer = $6)
		FROM iori.applications a JOIN iori.environments e USING (account_id, project_id, application_id)
		WHERE a.application_id = $1 AND e.environment_id = $2 AND a.account_id = $3 AND a.project_id = $4
			AND a.created_at = $5 AND e.created_at = $5`, target.app.ApplicationID, target.env.EnvironmentID,
		target.app.AccountID, target.app.ProjectID, target.createdAt, confirmationIssuer).
		Scan(&app, &env, &receipts, &audits, &environments, &proofs)
	wantProofs := wantMutations - 1 // The original reservation has no registration proof.
	if err != nil || app != wantApp || env != wantEnv || receipts != wantMutations || audits != wantMutations ||
		environments != 1 || proofs != wantProofs {
		t.Fatalf("confirmation state app=%t env=%t receipts=%d audits=%d environments=%d proofs=%d err=%v; want app=%t env=%t receipts=%d audits=%d environments=1 proofs=%d",
			app, env, receipts, audits, environments, proofs, err, wantApp, wantEnv, wantMutations, wantMutations, wantProofs)
	}
}

func assertEnvironmentConfirmationState(t *testing.T, db *pgxpool.Pool, address store.Address, wantConfirmed bool, wantMutations int) {
	t.Helper()
	var confirmed bool
	var receipts, audits int
	err := db.QueryRow(t.Context(), `SELECT confirmed,
		(SELECT count(*) FROM iori.operation_receipts WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)),
		(SELECT count(*) FROM iori.audit_events WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4))
		FROM iori.environments WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)`,
		address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID).Scan(&confirmed, &receipts, &audits)
	if err != nil || confirmed != wantConfirmed || receipts != wantMutations || audits != wantMutations {
		t.Fatalf("Environment confirmed=%t receipts=%d audits=%d err=%v; want confirmed=%t receipts and audits=%d",
			confirmed, receipts, audits, err, wantConfirmed, wantMutations)
	}
}
