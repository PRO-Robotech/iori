// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// The fixture is the external owner of registration facts. It records what the
// provisioner recovered over HTTPS and serves it independently of Iori's query.
type namedRecoveryAuthority struct {
	*confirmationAuthority
	mu            sync.RWMutex
	registrations map[store.Address]service.RegistrationSnapshot
}

func (a *namedRecoveryAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	target := a.target.Load()
	if target != nil && actor.SubjectID == confirmationCreator && object == "iori_application:"+target.app.ApplicationID &&
		(relation == "v_listenvironments" || relation == "v_readdraft") {
		return true, nil
	}
	return a.confirmationAuthority.Check(ctx, actor, object, relation)
}

func (a *namedRecoveryAuthority) ApplicationConfirmed(ctx context.Context, address store.Address) (bool, error) {
	snapshot, err := a.CheckRegistration(ctx, service.RegistrationQuery{Address: address})
	return snapshot.Outcome == service.RegistrationConfirmed, err
}

func (a *namedRecoveryAuthority) CheckRegistration(_ context.Context, query service.RegistrationQuery) (service.RegistrationSnapshot, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	snapshot, found := a.registrations[query.Address]
	if !found {
		return service.RegistrationSnapshot{Outcome: service.RegistrationMismatch}, nil
	}
	snapshot.ObservedAt = a.now()
	return snapshot, nil
}

func (a *namedRecoveryAuthority) register(address store.Address, sourceVersion string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fact := service.RegistrationQuery{
		Address: address, SourceVersion: sourceVersion, Object: "iori_application:" + address.ApplicationID,
		Ancestors:     []string{"project:" + address.ProjectID, "account:" + address.AccountID},
		ModelRevision: confirmationModel, ModelDigest: confirmationModelDigest,
	}
	if address.EnvironmentID != "" {
		fact.Object = "iori_environment:" + address.EnvironmentID
		fact.Ancestors = append([]string{"iori_application:" + address.ApplicationID}, fact.Ancestors...)
	}
	a.registrations[address] = service.RegistrationSnapshot{RegistrationQuery: fact, Outcome: service.RegistrationConfirmed}
}

func TestO08NamedReservationRecovery(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestO08NamedReservationRecovery$' to start the isolated PostgreSQL fixture")
	}
	ctx := t.Context()
	const database = "iori_o08_named_recovery_test"
	admin := newTestDatabase(t, socket, database)
	mustExec(t, admin, `CREATE ROLE iori_o08_named_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	mustExec(t, admin, `GRANT iori_runtime TO iori_o08_named_runtime`)
	base := new(testAuthorities)
	authority := &namedRecoveryAuthority{
		confirmationAuthority: &confirmationAuthority{testAuthorities: base},
		registrations:         make(map[store.Address]service.RegistrationSnapshot),
	}
	authority.epoch.Store(time.Now().Unix())
	repo, err := store.New(testPoolInDB(t, socket, "iori_o08_named_runtime", database), base)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	const keyID = "o08-named"
	preconditions, err := service.NewPreconditionKeys(keyID, map[string][]byte{keyID: bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys(keyID, map[string][]byte{keyID: bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authority, authority, testManifest{base}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version1, Normalize: spec.NormalizeDL01})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithReservations(repo, authority)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithCatalog(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	signing := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	verifier, err := regproof.NewVerifier(confirmationAudience, []regproof.TrustedKey{{
		Issuer: confirmationIssuer, KeyID: confirmationKeyID, PublicKey: signing.Public().(ed25519.PublicKey),
		Scopes: []regproof.Scope{
			{Kind: regproof.Application, AccountID: fixtureAccount, ProjectID: fixtureProject, ProvisionerProfile: confirmationProfile},
			{Kind: regproof.Environment, AccountID: fixtureAccount, ProjectID: fixtureProject, ProvisionerProfile: confirmationProfile},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithConfirmation(service.ConfirmationConfig{
		Registry: authority, Initiators: authority, Proofs: verifier,
		Provisioners:    []service.ProvisionerProfile{{SubjectID: confirmationSubject, ClientID: confirmationClient, Name: confirmationProfile}},
		CatalogRevision: confirmationCatalog, ModelRevision: confirmationModel, ModelDigest: confirmationModelDigest,
		Now: authority.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := apihttp.New(svc, authority, true)
	if err != nil {
		t.Fatal(err)
	}

	type lostReply struct {
		result      httpResult
		committedAt time.Time
		err         error
	}
	var dropNext atomic.Bool
	lost := make(chan lostReply, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !dropNext.CompareAndSwap(true, false) {
			api.ServeHTTP(w, r)
			return
		}
		reply := httptest.NewRecorder()
		api.ServeHTTP(reply, r)
		capture := lostReply{result: httpResult{status: reply.Code, header: reply.Header(), body: reply.Body.Bytes()}}
		op := new(operation.Operation)
		if capture.err = protojson.Unmarshal(capture.result.body, op); capture.err == nil {
			// An independent connection must already see the committed receipt before we drop the TLS reply.
			capture.err = admin.QueryRow(r.Context(), `SELECT committed_at FROM iori.operation_receipts WHERE operation_id = $1`,
				op.GetId()).Scan(&capture.committedAt)
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			capture.err = errors.Join(capture.err, err)
		} else {
			_ = conn.Close()
		}
		lost <- capture
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 8 * time.Second
	// A fresh connection ensures Go's transport cannot automatically retry a POST
	// carrying an Idempotency-Key on a reused connection after EOF.
	client.Transport.(*http.Transport).DisableKeepAlives = true
	post := func(path, payload, key, bearer string) httpResult {
		return callHTTP(ctx, client, server.URL, http.MethodPost, path, payload, key, bearer)
	}
	dropCreateReply := func(path, payload, key string) {
		t.Helper()
		dropNext.Store(true)
		result := post(path, payload, key, fixtureToken)
		if !errors.Is(result.err, io.EOF) || result.status != 0 || len(result.header) != 0 || len(result.body) != 0 {
			t.Fatalf("expected the connection to close without a response: status=%d headers=%v err=%v", result.status, result.header, result.err)
		}
	}
	replay := func(path, payload, key string, expected proto.Message, createdAt time.Time) {
		t.Helper()
		var capture lostReply
		select {
		case capture = <-lost:
		case <-time.After(client.Timeout):
			t.Fatal("did not capture the response before the connection closed")
		}
		if capture.err != nil || !capture.committedAt.Equal(createdAt) {
			t.Fatalf("receipt visible before closing the connection committed at %s, recovered draft created at %s: %v",
				capture.committedAt, createdAt, capture.err)
		}
		original, repeated := new(operation.Operation), new(operation.Operation)
		originalAttempt := capture.result.decode(t, original)
		replayAttempt := post(path, payload, key, fixtureToken).decode(t, repeated)
		if !original.GetDone() || !ids.IsValid(original.GetId(), "ior") ||
			!original.GetCreatedAt().AsTime().Equal(createdAt) || original.GetResponse().UnmarshalTo(expected) != nil ||
			!proto.Equal(original, repeated) || originalAttempt == replayAttempt {
			t.Fatalf("original and replayed operations did not preserve the reservation: original=%v repeated=%v", original, repeated)
		}
	}
	get := func(path string, result proto.Message) {
		t.Helper()
		req := callHTTP(ctx, client, server.URL, http.MethodGet, path, "", "", fixtureToken)
		req.decode(t, result)
		if req.header.Get("Content-Type") != "application/json" || req.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected read response headers: %v", req.header)
		}
	}
	getByName := func(path, query, name string, result proto.Message) {
		t.Helper()
		filter := url.Values{"filter": {fmt.Sprintf(`name=%q`, name)}}
		get(path+"?"+query+"&"+filter.Encode(), result)
	}
	confirm := func(path string, address store.Address, createdAt time.Time, key string) {
		t.Helper()
		sourceVersion := createdAt.UTC().Format(time.RFC3339)
		authority.register(address, sourceVersion)
		body := func(origin time.Time) string {
			proof := signRegistration(t, signing, address, origin, authority.now(), uuid.NewString())
			return fmt.Sprintf(`{"catalogRevision":%q,"registrationProof":%q}`, confirmationCatalog, proof)
		}
		post(path, body(createdAt.Add(time.Second)), key, confirmationToken).fail(t, 400, codes.FailedPrecondition, "PROVISIONING_INCOMPLETE")
		decodeConfirmation(t, post(path, body(createdAt), key, confirmationToken), address)
	}

	const (
		appName     = "o08-draft-application"
		initialName = "o08-initial"
		envName     = "o08-draft-environment"
		appKey      = "o08-create-application"
		envKey      = "o08-create-environment"
	)
	applicationID := regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentID := regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	appBody := func(name string) string {
		return fmt.Sprintf(`{"projectId":%q,"name":%q,"initialEnvironmentName":%q}`, fixtureProject, name, initialName)
	}
	post(catalogAppsPath, appBody(appName+"-neighbor"), "o08-neighbor-app", fixtureToken).decode(t, new(operation.Operation))
	dropCreateReply(catalogAppsPath, appBody(appName), appKey)
	apps := new(ioriv1.ListApplicationsResponse)
	getByName(catalogAppsPath, "projectId="+fixtureProject, appName, apps)
	if len(apps.GetApplications()) != 1 || apps.NextPageToken != nil {
		t.Fatalf("expected exactly one application for the saved name %q: %v", appName, apps)
	}
	app := apps.GetApplications()[0]
	if !applicationID.MatchString(app.GetId()) || app.GetAccountId() != fixtureAccount || app.GetProjectId() != fixtureProject ||
		app.GetName() != appName || app.GetRegistration() != "pending" || !app.GetCreatedAt().IsValid() {
		t.Fatalf("invalid recovered application: %v", app)
	}
	appAddress := store.Address{AccountID: app.GetAccountId(), ProjectID: app.GetProjectId(), ApplicationID: app.GetId()}
	appPath := catalogAppsPath + "/" + app.GetId()
	appView := new(ioriv1.Application)
	get(appPath, appView)
	if !proto.Equal(appView, app) {
		t.Fatalf("point read differs from named application draft: %v / %v", appView, app)
	}
	appCreatedAt := appView.GetCreatedAt().AsTime()
	authority.target.Store(&confirmationTarget{app: appAddress})
	confirm(appPath+":confirmRegistration", appAddress, appCreatedAt, "o08-confirm-application")

	envs := new(ioriv1.ListEnvironmentsResponse)
	appQuery := "applicationId=" + app.GetId()
	getByName(catalogEnvsPath, appQuery, initialName, envs)
	if len(envs.GetEnvironments()) != 1 || envs.NextPageToken != nil {
		t.Fatalf("expected exactly one initial environment for the recovered application: %v", envs)
	}
	initial := envs.GetEnvironments()[0]
	if !environmentID.MatchString(initial.GetId()) || initial.GetAccountId() != fixtureAccount || initial.GetProjectId() != fixtureProject ||
		initial.GetApplicationId() != app.GetId() || initial.GetName() != initialName || initial.GetRegistration() != "pending" ||
		!proto.Equal(initial.GetCreatedAt(), app.GetCreatedAt()) {
		t.Fatalf("initial environment no longer matches its original reservation: %v", initial)
	}
	appReceipt := new(ioriv1.ApplicationReservationReceipt)
	replay(catalogAppsPath, appBody(appName), appKey, appReceipt, appCreatedAt)
	if !proto.Equal(appReceipt.GetCommittedAt(), app.GetCreatedAt()) ||
		appReceipt.GetApplication().GetApplicationId() != app.GetId() ||
		appReceipt.GetApplication().GetAccountId() != fixtureAccount || appReceipt.GetApplication().GetProjectId() != fixtureProject ||
		appReceipt.GetInitialEnvironment().GetEnvironmentId() != initial.GetId() ||
		appReceipt.GetInitialEnvironment().GetApplicationId() != app.GetId() ||
		appReceipt.GetInitialEnvironment().GetAccountId() != fixtureAccount || appReceipt.GetInitialEnvironment().GetProjectId() != fixtureProject {
		t.Fatalf("recovered application and its initial environment differ from the original receipt: %v", appReceipt)
	}
	t.Logf("Application.Create: lost the committed HTTPS reply, recovered the exact draft by name, confirmed sourceVersion %s, and replayed the original receipt", appCreatedAt.UTC().Format(time.RFC3339))

	// Force distinct source versions so reusing the parent's timestamp cannot pass the Environment case.
	mustExec(t, admin, `SELECT pg_sleep_until($1)`, appCreatedAt.Add(time.Second))
	envBody := func(name string) string { return fmt.Sprintf(`{"applicationId":%q,"name":%q}`, app.GetId(), name) }
	post(catalogEnvsPath, envBody(envName+"-neighbor"), "o08-neighbor-env", fixtureToken).decode(t, new(operation.Operation))
	dropCreateReply(catalogEnvsPath, envBody(envName), envKey)
	getByName(catalogEnvsPath, appQuery, envName, envs)
	if len(envs.GetEnvironments()) != 1 || envs.NextPageToken != nil {
		t.Fatalf("expected exactly one environment for the saved name %q: %v", envName, envs)
	}
	env := envs.GetEnvironments()[0]
	if !environmentID.MatchString(env.GetId()) || env.GetId() == initial.GetId() ||
		env.GetAccountId() != fixtureAccount || env.GetProjectId() != fixtureProject || env.GetApplicationId() != app.GetId() ||
		env.GetName() != envName || env.GetRegistration() != "pending" || !env.GetCreatedAt().IsValid() {
		t.Fatalf("invalid recovered environment: %v", env)
	}
	envAddress := store.Address{AccountID: env.GetAccountId(), ProjectID: env.GetProjectId(), ApplicationID: env.GetApplicationId(), EnvironmentID: env.GetId()}
	envPath := catalogEnvsPath + "/" + env.GetId()
	envView := new(ioriv1.EnvironmentView)
	get(envPath, envView)
	if !proto.Equal(envView.GetEnvironment(), env) {
		t.Fatalf("point read differs from named environment draft: %v / %v", envView.GetEnvironment(), env)
	}
	envCreatedAt := envView.GetEnvironment().GetCreatedAt().AsTime()
	if !envCreatedAt.After(appCreatedAt) {
		t.Fatalf("expected separate application and environment creation times: %s / %s", appCreatedAt, envCreatedAt)
	}
	confirm(envPath+":confirmRegistration", envAddress, envCreatedAt, "o08-confirm-environment")
	envReceipt := new(ioriv1.EnvironmentReservationReceipt)
	replay(catalogEnvsPath, envBody(envName), envKey, envReceipt, envCreatedAt)
	if !proto.Equal(envReceipt.GetCommittedAt(), env.GetCreatedAt()) ||
		envReceipt.GetEnvironment().GetEnvironmentId() != env.GetId() ||
		envReceipt.GetEnvironment().GetApplicationId() != app.GetId() ||
		envReceipt.GetEnvironment().GetAccountId() != fixtureAccount || envReceipt.GetEnvironment().GetProjectId() != fixtureProject {
		t.Fatalf("recovered environment differs from the original receipt: %v", envReceipt)
	}
	t.Logf("Environment.Create: lost the committed HTTPS reply, recovered the exact draft by name, confirmed sourceVersion %s, and replayed the original receipt", envCreatedAt.UTC().Format(time.RFC3339))

	var appConfirmed, envConfirmed bool
	var appAt, envAt time.Time
	var environments, receipts, audit int
	if err := admin.QueryRow(ctx, `SELECT a.confirmed, e.confirmed, a.created_at, e.created_at,
		(SELECT count(*) FROM iori.environments WHERE application_id = a.application_id),
		(SELECT count(*) FROM iori.operation_receipts WHERE application_id = a.application_id),
		(SELECT count(*) FROM iori.audit_events WHERE application_id = a.application_id)
		FROM iori.applications a JOIN iori.environments e USING (account_id, project_id, application_id)
		WHERE a.account_id = $1 AND a.project_id = $2 AND a.application_id = $3 AND e.environment_id = $4`,
		fixtureAccount, fixtureProject, app.GetId(), env.GetId()).
		Scan(&appConfirmed, &envConfirmed, &appAt, &envAt, &environments, &receipts, &audit); err != nil {
		t.Fatal(err)
	}
	if !appConfirmed || !envConfirmed || !appAt.Equal(appCreatedAt) || !envAt.Equal(envCreatedAt) ||
		environments != 3 || receipts != 5 || audit != 5 {
		t.Fatalf("unexpected state after named recovery and exact replay: confirmed app=%t env=%t, created at %s / %s, counts env=%d receipts=%d audit=%d",
			appConfirmed, envConfirmed, appAt, envAt, environments, receipts, audit)
	}
}
