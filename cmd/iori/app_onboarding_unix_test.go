//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	appOnboardingTestPath     = "/iori/v1/applications/" + reservationApp
	appOnboardingTestIssuer   = "https://cluster.example/oidc"
	appOnboardingTestAudience = "urn:iori:fixture:workload"
	appOnboardingTestCluster  = "site"
)

func TestAppOnboardingArguments(t *testing.T) {
	base := "app create --name api --env-name staging "
	for _, command := range []string{
		base + "--plan --confirm-grant " + strings.Repeat("a", 64),
		base + "--plan --project " + adminProjectFixtureID,
		base + "--plan --reserve-only=false",
		base + "--plan --intent-file old",
		base + "--timeout 1s",
		base + "--confirm-grant malformed",
		"app create --name iap-invalid --env-name staging --plan",
		"app create --name api --plan",
		"image import --app= --source " + fixtureImportSource,
		"image import --app app/ien-invalid --source " + fixtureImportSource,
	} {
		if _, err := parseCommand(strings.Fields(command)); err == nil {
			t.Errorf("unexpectedly accepted %q", command)
		}
	}
	cmd, err := parseCommand(strings.Fields(base + "--plan"))
	if err != nil || cmd.name != "app onboarding" || cmd.output != "table" {
		t.Fatal("preview did not select the first application path", err)
	}
}

func TestAppOnboardingThroughAttachedAdmin(t *testing.T) {
	f := newAppOnboardingFixture(t)
	configured, signIn := f.configure()
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	count := func(stage string) int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.count[stage]
	}
	assertOutput := func(stdout, stderr string) {
		t.Helper()
		for _, private := range []string{f.primary, f.registration, "private-server-error"} {
			if strings.Contains(out.String(), private) || strings.Contains(diag.String(), private) {
				t.Fatal("admin exposed a bearer or private response body")
			}
		}
		if (stdout == "" && out.Len() != 0) || !strings.Contains(out.String(), stdout) || !strings.Contains(diag.String(), stderr) {
			t.Fatalf("wanted %q / %q, got %q / %q", stdout, stderr, &out, &diag)
		}
		out.Reset()
		diag.Reset()
	}
	const choose = "context use --project project/" + adminProjectFixtureID + "\n"
	const base = "app create --name api --env-name staging "
	const preview = "create app --name api --env-name staging --plan -o json\n"
	const importImage = "image import --source " + fixtureImportSource + "\n"
	var confirm, selectApp, apply string
	script := firstApplyScript{steps: []func() string{
		func() string { signIn(); return preview },
		func() string {
			assertOutput("", "Select a project with")
			return choose + preview
		},
		func() string {
			var planned struct {
				Grants  []json.RawMessage `json:"grants"`
				Confirm string            `json:"confirmCommand"`
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if json.Unmarshal([]byte(lines[len(lines)-1]), &planned) != nil || len(planned.Grants) != 6 || count("grant") != 0 || count("reserve") != 0 ||
				!strings.HasPrefix(planned.Confirm, base+"--confirm-grant ") {
				t.Fatal("plan did not preview precisely six Iori grants without writes", out.String())
			}
			confirm = planned.Confirm + "\n"
			assertOutput("iori.image_publisher", "")
			return strings.NewReplacer("staging", "other", "app create", "create app").Replace(confirm)
		},
		func() string {
			assertOutput("", "confirmation differs")
			if count("grant") != 0 || count("reserve") != 0 {
				t.Fatal("a changed name used an old confirmation")
			}
			return strings.Replace(confirm, "app create", "create app", 1)
		},
		func() string {
			assertOutput("", "project owner or administrator")
			if count("grant") != 0 || count("reserve") != 0 {
				t.Fatal("denied grant progressed")
			}
			return confirm
		},
		func() string {
			assertOutput("", "checking the project reader grants")
			return confirm
		},
		func() string {
			assertOutput("", "earlier grant outcome is unknown")
			if count("grant") != 1 || count("reserve") != 0 {
				t.Fatal("invisible grant was repeated or accepted")
			}
			f.mu.Lock()
			f.readerVisible = true
			f.mu.Unlock()
			return confirm
		},
		func() string {
			assertOutput("", "reserving the application")
			return confirm
		},
		func() string {
			assertOutput("", "requesting the first controller assignment")
			return confirm
		},
		func() string {
			selectApp = "context use --app app/" + reservationApp + "\n"
			apply = "apply env/" + reservationEnv + " -f FILE --if-empty --wait"
			for _, command := range []string{selectApp, "image import --source SOURCE_IMAGE", apply} {
				if !strings.Contains(out.String(), command) {
					t.Fatalf("registration omitted the next command %s", command)
				}
			}
			assertOutput("Controller assignment generation 1 is pending_barrier.", "")
			return confirm
		},
		func() string {
			assertOutput("Workload federation enrolled.", "")
			if count("reserve") != 2 || count("grant") != 6 || count("register") != 2 ||
				count("service account") != 1 || count("key issuance") != 1 || count("enroll") != 1 || count("assign") != 2 {
				t.Fatal("confirmed replay repeated a completed stage or skipped initial setup", f.count)
			}
			return selectApp + importImage
		},
		func() string {
			assertOutput(reservationApp, "invalid image publication response")
			return importImage
		},
		func() string {
			assertOutput(fixtureImportImage, "")
			return "image import --app app/api --source " + fixtureImportSource + "\n"
		},
		func() string {
			assertOutput(fixtureImportImage, "")
			f.mu.Lock()
			f.foreignApp = true
			f.mu.Unlock()
			return "image import --app app/api --source " + fixtureImportSource + "\n"
		},
		func() string {
			assertOutput("", "invalid Iori application list")
			if count("image") != 3 {
				t.Fatal("a name returned by a different Project reached the pipeline")
			}
			return "put worker.yaml\n" + onboardingTestSpec() + "\n.\n" + strings.Replace(apply, "FILE", "worker.yaml", 1) + "\n"
		},
		func() string {
			var deployment struct {
				Revision string `json:"revision"`
				Status   struct {
					State   string `json:"state"`
					Address struct {
						EnvironmentID string `json:"environmentId"`
					} `json:"address"`
				} `json:"status"`
			}
			if json.Unmarshal(out.Bytes(), &deployment) != nil || deployment.Revision != "1" || deployment.Status.State != "ready" ||
				deployment.Status.Address.EnvironmentID != reservationEnv {
				t.Fatal("first apply did not confirm readiness of revision 1 at the exact new environment")
			}
			assertOutput(`"state":"ready"`, "")
			return choose + importImage
		},
		func() string {
			assertOutput(adminProjectFixtureID, "select an application")
			if count("image") != 3 {
				t.Fatal("the cleared app context reached the pipeline")
			}
			return "context clear\nimage import --app " + reservationApp + " --source " + fixtureImportSource + "\nexit\n"
		},
	}}
	if code := adminSession(ctx, root, configured, &script, &out, &diag); code != 0 || count("image") != 4 ||
		count("apply") != 1 || count("status") != 1 {
		t.Fatalf("attached admin ended with code %d", code)
	}
	assertOutput(fixtureImportImage, "")
	f.mu.Lock()
	f.newSession = true
	f.mu.Unlock()
	reconnect := firstApplyScript{steps: []func() string{func() string { signIn(); return choose + confirm + "exit\n" }}}
	if code := adminSession(ctx, root, configured, &reconnect, &out, &diag); code != 6 || count("grant") != 6 ||
		count("reserve") != 2 || count("name conflict") != 1 {
		t.Fatalf("new session adopted the occupied name or emitted the wrong conflict, exit %d", code)
	}
	assertOutput(adminProjectFixtureID, "NAME_CONFLICT")
}

func onboardingTestSpec() string {
	return strings.Replace(firstApplyTestSpec, "zot.test/apps/api@"+firstApplyTestDigest, fixtureImportImage, 1)
}

type appOnboardingFixture struct {
	*firstApplyFixture
	created, expires                time.Time
	appConfirmationID, enrollmentID string
	account                         *iamv1.ServiceAccount
	key                             *iamv1.ServiceAccountOAuthClient
	accountOp, keyOp                *operation.Operation
	readerVisible, foreignApp       bool
}

func newAppOnboardingFixture(t *testing.T) *appOnboardingFixture {
	base := newFirstApplyFixture(t)
	f := &appOnboardingFixture{firstApplyFixture: base, created: time.Now().UTC().Truncate(time.Second),
		appConfirmationID: ids.NewID("ior"), enrollmentID: ids.NewID("ior")}
	f.expires = f.created.Add(time.Hour)
	labels := map[string]string{ioriclient.WorkloadReservationLabel: f.reserveID}
	workload := &iamv1.ServiceAccount{Id: ids.NewID("sva"), AccountId: adminProjectAccount,
		Name: "iori-" + reservationApp, Enabled: true, Labels: labels}
	key := &iamv1.ServiceAccountOAuthClient{Id: ids.NewID("soc"), SvaId: workload.Id, Name: reservationApp,
		CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED, CreatedByUserId: adminProjectUserID,
		CreatedAt: timestamppb.New(f.created), ExpiresAt: timestamppb.New(f.expires), Labels: labels}
	f.account, f.key = workload, key
	f.accountOp = onboardingOperation(t, ids.NewID("iop"),
		&iamv1.CreateServiceAccountMetadata{AccountId: adminProjectAccount, ServiceAccountId: workload.Id}, workload)
	f.keyOp = onboardingOperation(t, ids.NewID("iop"),
		&iamv1.IssueSAKeyMetadata{AccountId: adminProjectAccount, ServiceAccountId: workload.Id, KeyId: key.Id},
		&iamv1.IssueSAKeyResponse{Key: key, ClientId: key.Id, KeyId: key.Id, Audiences: []string{appOnboardingTestAudience}})
	f.bindings, f.grantOperations = nil, nil
	grants := adminProjectReadGrants(adminProjectFixtureID, adminProjectReader, adminProjectControl)
	grants = append(grants, adminProjectApplicationGrants(adminProjectFixtureID, reservationApp, reservationEnv, adminProjectUserID, adminProjectControl)...)
	for _, grant := range grants {
		binding := projectGrantRecoveryBinding(ids.NewID("acb"), grant)
		binding.GrantedByUserId = adminProjectUserID
		f.bindings = append(f.bindings, binding)
		f.grantOperations = append(f.grantOperations, onboardingOperation(t, ids.NewID("iop"),
			&iamv1.CreateAccessBindingMetadata{AccessBindingId: binding.Id}, binding))
	}
	return f
}

func onboardingOperation(t *testing.T, id string, metadata, result proto.Message) *operation.Operation {
	t.Helper()
	meta, err := anypb.New(metadata)
	if err != nil {
		t.Fatal(err)
	}
	value, err := anypb.New(result)
	if err != nil {
		t.Fatal(err)
	}
	return &operation.Operation{Id: id, PrincipalType: "user", PrincipalId: adminProjectUserID, CreatedBy: adminProjectUserID,
		Metadata: meta, Done: true, Result: &operation.Operation_Response{Response: value}}
}

func (f *appOnboardingFixture) configure() (profile, func()) {
	t := f.t
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) { f.servePublic(w, r, false) })
	kaname := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) { f.servePublic(w, r, true) })
	auth := configureDirectKanameProfile(t, kaname)
	auth.profile.APIURL, auth.profile.Audience = server.URL, server.URL
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(auth.dir, "workload.pub")
	writeFixture(t, path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}))
	auth.profile.Registration.GrantAccounts = ioriclient.ProjectGrantAccounts{ReaderID: adminProjectReader, ControllerID: adminProjectControl}
	auth.profile.Registration.WorkloadFederation = &workloadFederationProfile{ClusterID: appOnboardingTestCluster, OIDCIssuer: appOnboardingTestIssuer,
		PublicKeyFile: path, VaultAudience: appOnboardingTestAudience, TTLSeconds: 3600}
	return auth.profile, func() {
		t.Helper()
		primary, err := credentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		registration, err := registrationCredentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		native, err := auth.profile.registrationLoginProfile()
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.primary = auth.save(t, primary, auth.profile, adminProjectUserID, adminProjectAccount, "2", server.URL, auth.expires)
		f.registration = auth.save(t, registration, native, adminProjectUserID, adminProjectAccount, "2", kaname.URL, auth.expires)
	}
}

func (f *appOnboardingFixture) servePublic(w http.ResponseWriter, r *http.Request, kaname bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	bearer := f.primary
	if kaname {
		bearer = f.registration
	}
	registration := ""
	if strings.HasSuffix(r.URL.Path, ":recoverRegistration") || strings.HasSuffix(r.URL.Path, ":enrollWorkloadIdentity") {
		registration = "Bearer " + f.registration
	}
	if bearer == "" || r.Header.Get("Authorization") != "Bearer "+bearer || r.Header.Get("Cookie") != "" ||
		r.Header.Get(wirejson.RegistrationAuthorizationHeader) != registration || r.Header.Get("X-Iori-Vault-Authorization") != "" {
		f.t.Error("request used the wrong public credential")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if kaname {
		f.serveOnboardingKaname(w, r)
		return
	}
	f.serveOnboardingIori(w, r)
}

func (f *appOnboardingFixture) serveOnboardingKaname(w http.ResponseWriter, r *http.Request) {
	const bindingPath = "/iam/v1/accessBindings"
	account, key := f.account, f.key
	accountPath := "/iam/v1/serviceAccounts/" + account.Id
	path := r.Method + " " + r.URL.Path
	send := func(message proto.Message) { _, _ = w.Write(projectGrantRecoveryJSON(f.t, message)) }
	switch path {
	case "GET /iam/v1/me", "GET /iam/v1/projects":
		f.firstApplyFixture.serveKaname(w, r)
	case "GET /iam/v1/projects/" + adminProjectFixtureID + "/ioriGrants":
		grants := make([]ioriclient.KanameProjectGrantDetails, 0, f.count["grant"])
		if f.readerVisible {
			for _, binding := range f.bindings[:f.count["grant"]] {
				row, err := ioriclient.ProjectGrantDetails(binding, adminProjectFixtureID, binding.Id)
				if err != nil {
					f.t.Error(err)
				}
				grants = append(grants, row)
			}
		}
		_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: grants})
	case "POST " + bindingPath:
		if f.count["grant denied"] == 0 {
			f.count["grant denied"]++
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"code":7,"message":"private-server-error"}`)
			return
		}
		i := f.count["grant"]
		if i >= len(f.bindings) {
			f.t.Error("duplicate grant submission")
			w.WriteHeader(http.StatusConflict)
			return
		}
		binding := f.bindings[i]
		body, _ := io.ReadAll(r.Body)
		want := &iamv1.CreateAccessBindingRequest{ScopeType: binding.ScopeType, ScopeId: binding.ScopeId,
			RoleId: binding.RoleId, Subjects: binding.Subjects, Target: binding.Target}
		var input iamv1.CreateAccessBindingRequest
		if protojson.Unmarshal(body, &input) != nil || !proto.Equal(&input, want) {
			f.t.Error("grant exceeded the planned role, subject or exact resource")
		}
		f.count["grant"]++
		if i == 0 {
			panic(http.ErrAbortHandler)
		}
		send(f.grantOperations[i])
	case "POST /iam/v1/childRegistrations:register":
		var input iamv1.RegisterChildRequest
		body, _ := io.ReadAll(r.Body)
		app := f.count["register"] == 0
		resource, id, parent := "iori.environment", reservationEnv, reservationApp
		if app {
			resource, id, parent = "iori.application", reservationApp, adminProjectFixtureID
		}
		if protojson.Unmarshal(body, &input) != nil || input.GetProjectId() != adminProjectFixtureID ||
			input.GetResourceType() != resource || input.GetResourceId() != id || input.GetParentId() != parent || f.count["grant"] != 6 {
			f.t.Error("native registration preceded scoped grants or changed its address")
		}
		f.count["register"]++
		fmt.Fprintf(w, `{"version":%q}`, firstApplyTestVersion)
	case "POST /iam/v1/serviceAccounts":
		body, _ := io.ReadAll(r.Body)
		var input iamv1.CreateServiceAccountRequest
		if protojson.Unmarshal(body, &input) != nil || input.GetAccountId() != adminProjectAccount || input.GetName() != account.Name ||
			input.GetLabels()[ioriclient.WorkloadReservationLabel] != f.reserveID || f.count["claim account"] != 1 {
			f.t.Error("workload account was not bound to the reserved application")
		}
		f.count["service account"]++
		send(f.accountOp)
	case "GET " + accountPath:
		send(f.account)
	case "POST " + accountPath + "/keys":
		body, _ := io.ReadAll(r.Body)
		var input iamv1.IssueSAKeyRequest
		if protojson.Unmarshal(body, &input) != nil || input.GetServiceAccountId() != account.Id || input.GetName() != reservationApp ||
			input.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED ||
			input.GetLabels()[ioriclient.WorkloadReservationLabel] != f.reserveID || f.count["claim key"] != 1 ||
			len(input.GetAudience()) != 1 || input.GetAudience()[0] != appOnboardingTestAudience ||
			len(input.GetTrustedSubjects()) != 1 || input.GetTrustedSubjects()[0].GetIssuer() != appOnboardingTestIssuer ||
			input.GetTrustedSubjects()[0].GetSubjectPattern() != "^system:serviceaccount:"+adminProjectAccount+":"+reservationApp+"$" {
			f.t.Error("federation was not bound to the distinct identity, installation and original reservation")
		}
		f.count["key issuance"]++
		send(f.keyOp)
	case "GET " + accountPath + "/keys":
		send(&iamv1.ListSAKeysResponse{Keys: []*iamv1.ServiceAccountOAuthClient{key}})
	case "GET /operations/" + f.accountOp.Id:
		send(f.accountOp)
	case "GET /operations/" + f.keyOp.Id:
		send(f.keyOp)
	default:
		for i, op := range f.grantOperations {
			if path == "GET /operations/"+op.Id {
				send(op)
				return
			}
			if path == "GET "+bindingPath+"/"+f.bindings[i].Id {
				send(f.bindings[i])
				return
			}
		}
		f.t.Errorf("unexpected Kaname route %s", path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *appOnboardingFixture) serveOnboardingIori(w http.ResponseWriter, r *http.Request) {
	account, key := f.account, f.key
	appAddress := strings.Replace(f.address, `,"environmentId":"`+reservationEnv+`"`, "", 1)
	ior := func(id string, response proto.Message) {
		value, err := anypb.New(response)
		if err != nil {
			f.t.Error(err)
			return
		}
		at := timestamppb.New(f.created)
		op := &operation.Operation{Id: id, Done: true, CreatedAt: at, ModifiedAt: at, CreatedBy: adminProjectUserID,
			PrincipalType: "user", PrincipalId: adminProjectUserID, Result: &operation.Operation_Response{Response: value}}
		_, _ = w.Write(projectGrantRecoveryJSON(f.t, op))
	}
	reserve := func() {
		var original ioriclient.ReservationInput
		_ = json.Unmarshal([]byte(f.bodies["reserve"]), &original)
		fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,
			"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ApplicationReservationReceipt","committedAt":%q,
			"application":%s,"initialEnvironment":%s,"recoveryProfile":%q}}`,
			f.reserveID, firstApplyTestTime, firstApplyTestTime, adminProjectUserID, adminProjectUserID,
			firstApplyTestTime, appAddress, f.address, original.RecoveryProfile)
	}
	application := &ioriv1.Application{Id: reservationApp, AccountId: adminProjectAccount, ProjectId: adminProjectFixtureID,
		Name: firstApplyTestApp, Registration: "confirmed", CreatedAt: timestamppb.New(f.created)}
	enrollment := &ioriv1.WorkloadEnrollment{OperationId: f.enrollmentID, ClusterId: appOnboardingTestCluster,
		ServiceAccountId: account.Id, ServiceAccountOperationId: f.accountOp.Id, ClientId: key.Id, KanameOperationId: f.keyOp.Id,
		Audience: appOnboardingTestAudience, ExpiresAt: timestamppb.New(f.expires)}
	enrolled := func() {
		ior(f.enrollmentID, &ioriv1.WorkloadEnrollmentReceipt{Result: "enrolled", CommittedAt: timestamppb.New(f.created),
			Application: &ioriv1.ApplicationAddress{AccountId: adminProjectAccount, ProjectId: adminProjectFixtureID, ApplicationId: reservationApp}})
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /iori/v1/applications":
		if f.newSession {
			f.count["name conflict"]++
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"code":6,"message":"private-server-error","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"NAME_CONFLICT"}]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var input ioriclient.ReservationInput
		if json.Unmarshal(body, &input) != nil || input.ProjectID != adminProjectFixtureID || input.Name != firstApplyTestApp ||
			input.InitialEnvironmentName != firstApplyTestName || !registrationrecovery.ValidProfile(input.RecoveryProfile) ||
			!f.readerVisible || f.count["grant"] != 2 {
			f.t.Error("application reservation preceded scoped reader grants or lost its names")
		}
		if f.mutation("reserve", r, body) == 1 {
			panic(http.ErrAbortHandler)
		}
		reserve()
	case "GET /operations/" + f.reserveID:
		reserve()
	case "POST " + appOnboardingTestPath + ":confirmRegistration", "POST " + firstApplyTestPath + ":confirmRegistration":
		app := strings.HasPrefix(r.URL.Path, appOnboardingTestPath)
		id, address, stage, wantRegistered := f.confirmationID, f.address, "confirm environment", 2
		if app {
			id, address, stage, wantRegistered = f.appConfirmationID, appAddress, "confirm application", 1
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"kanameSourceVersion":"`+firstApplyTestVersion+`"}` || f.count["register"] != wantRegistered {
			f.t.Error("confirmation did not follow the exact native registration")
		}
		f.mutation(stage, r, body)
		fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,
			"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt","committedAt":%q,
			"result":"confirmed","address":%s}}`,
			id, firstApplyTestTime, firstApplyTestTime, adminProjectUserID, adminProjectUserID, firstApplyTestTime, address)
	case "POST /iori/v1/reservations/" + f.reserveID + ":recoverRegistration":
		var input ioriv1.RecoverRegistrationInput
		body, _ := io.ReadAll(r.Body)
		var original ioriclient.ReservationInput
		_ = json.Unmarshal([]byte(f.bodies["reserve"]), &original)
		if protojson.Unmarshal(body, &input) != nil || !input.GetClaimWorkload() || input.GetRecoveryProfile() != original.RecoveryProfile ||
			r.Header.Get("Idempotency-Key") != f.keys["reserve"] || input.GetClusterId() != appOnboardingTestCluster ||
			input.GetWorkloadAudience() != appOnboardingTestAudience || f.count["confirm environment"] != 1 {
			f.t.Error("workload claim escaped the original reservation, actor, or installation")
		}
		fmt.Fprintf(w, `{"address":%s,"application":{"operationId":%q,"kanameSourceVersion":%q},
			"environment":{"operationId":%q,"kanameSourceVersion":%q},"workloadClaimed":true`,
			f.address, f.appConfirmationID, firstApplyTestVersion, f.confirmationID, firstApplyTestVersion)
		if input.GetWorkloadStep() == "" {
			f.count["claim account"]++
		} else if input.GetWorkloadStep() == "federation" && input.GetServiceAccountId() == account.Id &&
			input.GetServiceAccountOperationId() == f.accountOp.Id {
			f.count["claim key"]++
			fmt.Fprintf(w, `,"workloadObservation":{"serviceAccountId":%q,"serviceAccountOperationId":%q}`, account.Id, f.accountOp.Id)
		} else {
			f.t.Error("unexpected workload claim step")
		}
		fmt.Fprint(w, "}")
	case "POST " + appOnboardingTestPath + ":enrollWorkloadIdentity":
		var input ioriv1.EnrollWorkloadIdentityInput
		body, _ := io.ReadAll(r.Body)
		if protojson.Unmarshal(body, &input) != nil || input.GetServiceAccountId() != account.Id ||
			input.GetServiceAccountOperationId() != f.accountOp.Id || input.GetClientId() != key.Id ||
			input.GetKanameOperationId() != f.keyOp.Id || input.GetClusterId() != appOnboardingTestCluster ||
			!input.GetExpiresAt().AsTime().Equal(f.expires) || f.count["key issuance"] != 1 {
			f.t.Error("enrollment differed from the verified native issuance")
		}
		f.mutation("enroll", r, body)
		enrolled()
	case "GET /operations/" + f.enrollmentID:
		enrolled()
	case "GET " + appOnboardingTestPath:
		if r.URL.RawQuery != "" {
			if f.count["enroll"] != 1 || (r.URL.Query().Get("currentWorkloadEnrollment") != "true" &&
				r.URL.Query().Get("workloadEnrollmentOperationId") != f.enrollmentID) {
				f.t.Error("enrollment read did not prove the current exact issuance")
			}
			application.WorkloadEnrollment = enrollment
		}
		_, _ = w.Write(projectGrantRecoveryJSON(f.t, application))
	case "GET /iori/v1/applications":
		if r.URL.Query().Get("projectId") != adminProjectFixtureID || r.URL.Query().Get("filter") != `name="api"` {
			f.t.Error("named image import was not constrained to the exact project and application name")
		}
		if f.foreignApp {
			application.ProjectId = ids.NewID("prj")
		}
		_, _ = w.Write(projectGrantRecoveryJSON(f.t, &ioriv1.ListApplicationsResponse{Applications: []*ioriv1.Application{application}}))
	case "GET " + firstApplyTestPath:
		env := strings.TrimSuffix(appAddress, "}") + `,"id":"` + reservationEnv + `","name":"staging","registration":"confirmed"}`
		fmt.Fprintf(w, `{"environment":%s,"specState":"absent","writePrecondition":%q}`, env, firstApplyTestCAS)
	case "POST " + firstApplyTestPath + ":assignController":
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"controllerSubjectId":"`+adminProjectControl+`","expectedGeneration":"0"}` || f.count["enroll"] != 1 {
			f.t.Error("assignment changed controller or preceded workload federation")
		}
		if f.mutation("assign", r, body) == 1 {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, f.assign)
	case "GET /operations/" + f.assignID:
		fmt.Fprint(w, f.assign)
	case "GET " + firstApplyTestPath + "/controllerAssignment":
		fmt.Fprintf(w, `{"address":%s,"state":"pending_barrier","lastGeneration":"1","pending":{"generation":"1","controllerSubjectId":%q,"requestedAt":%q},
			"planState":"usable","protectedTargetsDigest":%q}`, f.address, adminProjectControl, firstApplyTestTime, firstApplyTestDigest)
	case "POST " + firstApplyTestPath + ":replaceSpec":
		var input ioriv1.ReplaceSpecInput
		body, _ := io.ReadAll(r.Body)
		if protojson.Unmarshal(body, &input) != nil || input.GetWritePrecondition() != firstApplyTestCAS ||
			len(input.GetSpec().GetComponents()) != 1 || input.GetSpec().GetComponents()[0].GetImage() != fixtureImportImage {
			f.t.Error("first apply lost the reserved target, empty precondition or published image")
		}
		f.mutation("apply", r, body)
		fmt.Fprint(w, f.replace)
	case "GET " + firstApplyTestPath + "/status":
		if r.URL.Query().Get("revision") != "1" || f.count["apply"] != 1 || f.count["image"] != 3 {
			f.t.Error("first apply did not read the exact committed revision after publication")
		}
		f.count["status"]++
		now := time.Now().UTC().Truncate(time.Second)
		observation := fmt.Sprintf(`{"specRevision":"1","assignmentGeneration":"1","observedAt":%q,"receivedAt":%q,"reportOperationId":%q,
			"reportRequestId":"7da47b89-bd70-40a5-bb62-e33eaa37807a","readyComponents":["worker"],"components":[{"componentId":"worker",
			"kind":"worker","state":"ready","expectedImageDigest":%q,"observedImages":[{"imageDigest":%q,"runtimeImageDigest":%q}]}]}`,
			now.Format(time.RFC3339), now.Format(time.RFC3339), f.specID, fixtureImportDigest, fixtureImportDigest, fixtureImportDigest)
		fmt.Fprintf(w, `{"address":%s,"revision":"1","desiredRevision":"1","evaluatedAt":%q,"state":"ready","result":"ready",
			"nextAction":"none","pendingRouteRetirements":0,"currentAssignmentGeneration":"1","freshUntil":%q,
			"lastObservation":%s,"lastVerified":%s,"diagnostics":[]}`,
			f.address, now.Format(time.RFC3339), now.Add(time.Minute).Format(time.RFC3339), observation, observation)
	case "POST " + fixtureImportURL:
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"source":"`+fixtureImportSource+`"}` || f.count["assign"] != 2 {
			f.t.Error("image publication escaped the prepared application or changed the pinned input")
		}
		f.count["image"]++
		image := fixtureImportImage
		if f.count["image"] == 1 {
			image = strings.Replace(image, adminProjectAccount, ids.NewID("acc"), 1)
		}
		fmt.Fprintf(w, `{"state":"published","image":%q}`, image)
	default:
		f.t.Errorf("unexpected Iori route %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}
