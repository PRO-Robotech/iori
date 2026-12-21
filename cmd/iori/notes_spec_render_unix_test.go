//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	notesFixtureConfig = "icf-0123456789abcdefg"
	notesFixtureSecret = "ise-0123456789abcdefg"
)

func TestNotesRenderArguments(t *testing.T) {
	const base = "spec render notes env/staging "
	for _, command := range []string{
		base + "--stage other",
		base + "--stage order --config config/" + notesFixtureConfig,
		base + "--stage order --secret-version 1",
		base + "--stage application --config config/" + notesFixtureConfig,
		base + "--stage application --config config/" + notesFixtureConfig + " --secret secret/" + notesFixtureSecret + " --secret-version 01",
		base + "--stage order --image",
		base + "--stage order --image=",
		base + "--stage order --image " + fixtureImportImage + " --image " + fixtureImportImage,
		"spec render notes env/ien-invalid --stage order",
	} {
		if _, err := parseCommand(strings.Fields(command)); err == nil {
			t.Errorf("unexpectedly accepted %q", command)
		}
	}
	cmd, err := parseCommand(strings.Fields(base + "--stage order"))
	if err != nil || cmd.output != "yaml" || cmd.envID != "staging" {
		t.Fatal("could not select the Notes order preview", err)
	}
	if suffix, menu := consoleCompletion("spec render no"); suffix != "tes " || menu != "" {
		t.Fatal("the protected console did not complete the Notes example")
	}
}

func TestNotesRenderImageArgument(t *testing.T) {
	for _, stage := range []string{
		"order",
		"migration --database-env env/order",
		"application --config config/" + notesFixtureConfig + " --secret secret/" + notesFixtureSecret,
	} {
		cmd, err := parseCommand(strings.Fields("spec render notes env/staging --stage " + stage + " --image=" + fixtureImportImage))
		if err != nil || cmd.notesSpec.image.Digest != fixtureImportDigest {
			t.Fatalf("custom Notes image was rejected for %s: %v", stage, err)
		}
	}
	for _, image := range []string{
		fixtureNotesSource,
		"https://" + fixtureImportImage,
		strings.Replace(fixtureImportImage, ":5000", ":5001", 1),
		strings.Replace(fixtureImportImage, ":5000", ":05000", 1),
		strings.Replace(fixtureImportImage, "iori/apps/", "iori/imports/", 1),
		strings.Replace(fixtureImportImage, "acc00000000000000001", "other", 1),
		strings.Replace(fixtureImportImage, reservationApp, reservationEnv, 1),
		strings.Replace(fixtureImportImage, "@", ":latest@", 1),
		strings.Split(fixtureImportImage, "@")[0] + ":latest",
		fixtureImportImage + "?private-value",
		strings.Replace(fixtureImportImage, fixtureImportDigest, "sha256:"+strings.Repeat("A", 64), 1),
		strings.TrimSuffix(fixtureImportImage, "a"),
	} {
		_, err := parseCommand([]string{"spec", "render", "notes", "env/staging", "--stage", "order", "--image", image})
		if err == nil || !strings.Contains(err.Error(), "canonical digest-pinned Zot application image") || strings.Contains(err.Error(), image) {
			t.Fatal("a noncanonical image was accepted or echoed")
		}
	}
}

func TestNotesRenderThroughAttachedAdmin(t *testing.T) {
	t.Setenv("IORI_ADMIN_NOTES_IMAGE", fixtureNotesSource)
	testNotesRenderThroughAttachedAdmin(t, fixtureImportImage, "")
}

func TestNotesRenderImportedImageThroughAttachedAdmin(t *testing.T) {
	t.Setenv("IORI_ADMIN_NOTES_IMAGE", "")
	image := alternateNotesImage()
	testNotesRenderThroughAttachedAdmin(t, image, " --image "+image)
}

func testNotesRenderThroughAttachedAdmin(t *testing.T, image, imageFlag string) {
	t.Helper()
	// Read the shipped example before the admin session switches to its private directory.
	template, err := os.ReadFile("../../examples/config-secret-postgres/iori.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f := newNotesRenderFixture(t, image)
	configured, signIn := f.configureNotes()
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	assertOutput := func(stdout, diagnostics string) {
		t.Helper()
		for _, private := range []string{f.primary, f.registration, f.vault, "private-server-message"} {
			if strings.Contains(out.String(), private) || strings.Contains(diag.String(), private) {
				t.Fatal("declaration or diagnostics exposed credential material")
			}
		}
		if (stdout == "" && out.Len() != 0) || !strings.Contains(out.String(), stdout) || !strings.Contains(diag.String(), diagnostics) {
			t.Fatalf("wanted %q / %q, got %q / %q", stdout, diagnostics, &out, &diag)
		}
		out.Reset()
		diag.Reset()
	}
	assertAbsent := func(file string) {
		t.Helper()
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("a partial or unauthorized declaration was written to %s", file)
		}
	}
	const orderCommand = "spec render notes env/staging --stage order --out-file order.yaml"
	order := orderCommand + imageFlag + "\n"
	final := "spec render notes env/staging --stage application --config config/" + notesFixtureConfig +
		" --config-version 2 --secret secret/" + notesFixtureSecret + " --out-file notes.yaml" + imageFlag + "\n"
	const choose = "context use --project project/" + adminProjectFixtureID + "\ncontext use --app app/" + reservationApp + "\n"
	script := firstApplyScript{steps: []func() string{func() string { signIn(); return choose }}}
	if imageFlag != "" {
		foreignAccount := strings.Replace(image, adminProjectAccount, "acc00000000000000002", 1)
		foreignApp := strings.Replace(image, reservationApp, "iap-0123456789abcdefh", 1)
		script.steps = append(script.steps, func() string {
			return orderCommand + "\n" + strings.Replace(order, image, foreignAccount, 1) + strings.Replace(order, image, foreignApp, 1)
		}, func() string {
			if strings.Count(diag.String(), "--image must refer to the selected application's Zot repository.") != 2 ||
				strings.Contains(diag.String(), foreignAccount) || strings.Contains(diag.String(), foreignApp) {
				t.Fatal("foreign image references were accepted or exposed")
			}
			assertOutput(reservationApp, "with a configured Notes image")
			assertAbsent("order.yaml")
			f.mu.Lock()
			f.orderImageUnavailable = true
			f.mu.Unlock()
			return order
		}, func() string {
			if !strings.Contains(diag.String(), "IMAGE_UNAVAILABLE_TO_TARGET") {
				t.Fatal("the server's image availability check did not block rendering")
			}
			assertOutput("", "image import --app app/"+reservationApp+" --source SOURCE_IMAGE")
			assertAbsent("order.yaml")
			f.mu.Lock()
			f.orderImageUnavailable = false
			f.mu.Unlock()
			if code := run(t.Context(), strings.Fields(order), &out, &diag); code != 0 {
				t.Fatal("the standalone CLI could not render the imported image")
			}
			return "\n"
		})
	} else {
		script.steps = append(script.steps, func() string { return order })
	}
	script.steps = append(script.steps,
		func() string {
			stdout := reservationApp
			if imageFlag != "" {
				stdout = ""
				if !strings.Contains(diag.String(), "Use the same --image when rendering the migration and application declarations.") {
					t.Fatal("the order did not provide image guidance for the next stage")
				}
			}
			assertOutput(stdout, "\napply env/"+reservationEnv+" -f order.yaml --if-empty\n")
			file, err := readSpec("order.yaml")
			if err != nil || !proto.Equal(file, f.order.Spec) {
				t.Fatal("the staged order file did not contain one exact suspended-worker declaration", err)
			}
			apply := "apply env/" + reservationEnv + " -f order.yaml --if-empty\n"
			if imageFlag != "" {
				return apply + strings.Replace(final, image, fixtureImportImage, 1)
			}
			return apply + final
		})
	if imageFlag != "" {
		script.steps = append(script.steps, func() string {
			assertOutput(`"revision":"1"`, "Use the same --image as the saved order.")
			assertAbsent("notes.yaml")
			return final
		})
	}
	script.steps = append(script.steps,
		func() string {
			stdout := `"revision":"1"`
			if imageFlag != "" {
				stdout = ""
			}
			assertOutput(stdout, "PostgreSQL reports Pending")
			assertAbsent("notes.yaml")
			f.mu.Lock()
			f.ready = true
			f.foreignConfig = true
			f.mu.Unlock()
			return final
		},
		func() string {
			assertOutput("", "Use a registered config from env/"+reservationEnv)
			assertAbsent("notes.yaml")
			f.mu.Lock()
			f.foreignConfig = false
			f.mu.Unlock()
			return strings.Replace(final, "--config-version 2", "--config-version 1", 1)
		},
		func() string {
			assertOutput("", "REFERENCE_UNAVAILABLE_TO_TARGET")
			assertAbsent("notes.yaml")
			f.mu.Lock()
			f.revokeOnValidate = true
			f.mu.Unlock()
			return final
		},
		func() string {
			assertOutput("", "exact config workload binding is REVOKED")
			assertAbsent("notes.yaml")
			f.mu.Lock()
			f.revokeOnValidate = false
			f.revoked = false
			f.duplicateOnValidate = true
			f.mu.Unlock()
			return final
		},
		func() string {
			assertOutput("", "rechecking the selected environment")
			assertAbsent("notes.yaml")
			f.mu.Lock()
			f.duplicateOnValidate = false
			f.duplicateTarget = false
			f.mu.Unlock()
			return final + final
		},
		func() string {
			assertOutput("", "\napply env/"+reservationEnv+" -f notes.yaml --if-revision 1 --wait\n")
			declaration, err := readSpec("notes.yaml")
			if err != nil || len(declaration.GetDatabaseRequests()) != 1 || declaration.GetDatabaseRequests()[0].GetId() != notesDatabaseRequest ||
				len(declaration.GetComponents()) != 1 {
				t.Fatal("could not re-read the exact final Notes declaration", err)
			}
			example := strings.NewReplacer(
				"registry.example.com/demo/iori-notes@sha256:REPLACE_WITH_IMAGE_DIGEST", image,
				"REPLACE_WITH_CONFIG_ID", notesFixtureConfig, "REPLACE_WITH_CONFIG_VERSION", "2",
				"REPLACE_WITH_SECRET_ID", notesFixtureSecret, "REPLACE_WITH_SECRET_VERSION", "5",
				"REPLACE_WITH_DATABASE_SOURCE_ID", f.source, "REPLACE_WITH_DATABASE_VERSION", f.dbVersion,
			).Replace(string(template))
			samplePath := t.TempDir() + "/iori.yaml"
			writeFixture(t, samplePath, []byte(example))
			shipped, err := readSpec(samplePath)
			if err != nil {
				t.Fatal(err)
			}
			canonical, err := spec.NormalizeV1(shipped, spec.Version4)
			if err != nil || !proto.Equal(declaration, canonical.Spec) {
				t.Fatal("the shipped application differs from spec render notes", err)
			}
			component := declaration.GetComponents()[0]
			if component.GetComponentId() != "app" || component.GetRoute() != nil || component.GetKind() != "web" || component.GetSuspended() || component.GetImage() != image ||
				component.GetReadinessProbe().GetPath() != "/readyz" || len(component.GetBindings()) != 4 {
				t.Fatal("rendered Notes failed to preserve its published image or workload shape")
			}
			for _, binding := range component.GetBindings() {
				switch binding.GetKind() {
				case "config":
					if binding.GetRef().GetVersion() != "2" || binding.GetRef().GetId() != notesFixtureConfig || binding.GetKey() != "marker" {
						t.Fatal("Config did not pin earlier exact version and key")
					}
				case "secret":
					if binding.GetRef().GetVersion() != "5" || binding.GetRef().GetId() != notesFixtureSecret || binding.GetKey() != "write_token" {
						t.Fatal("Secret did not pin the verified current version and key")
					}
				case "database":
					if binding.GetRef().GetVersion() != f.dbVersion || binding.GetRef().GetId() != f.source {
						t.Fatal("Database did not pin the accepted order's exact source and native version")
					}
				default:
					t.Fatal("unexpected runtime binding")
				}
			}
			return "exit\n"
		},
	)
	if code := adminSession(ctx, root, configured, &script, &out, &diag); code != 0 || f.count["order saved"] != 1 ||
		f.count["application validated"] != 5 {
		t.Fatalf("Notes render journey ended with exit %d and unexpected validation or write counts", code)
	}
}

type notesRenderFixture struct {
	*appOnboardingFixture
	vault, source, dbVersion                        string
	order                                           spec.Normalized
	notesBindings                                   map[string]*iamv1.AccessBinding
	ready, foreignConfig, revokeOnValidate, revoked bool
	duplicateOnValidate, duplicateTarget            bool
	orderImageUnavailable                           bool
	serveExtraIori                                  func(http.ResponseWriter, *http.Request) bool
}

func newNotesRenderFixture(t *testing.T, image string) *notesRenderFixture {
	t.Helper()
	base := newAppOnboardingFixture(t)
	base.count["enroll"] = 1
	order, err := spec.NormalizeV1(notesOrderSpec(image), spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	f := &notesRenderFixture{appOnboardingFixture: base, order: order, dbVersion: databaseidentity.RegisteredVersion(base.created),
		source:        databaseidentity.SourceID("fixture", adminProjectAccount, adminProjectFixtureID, reservationApp, reservationEnv, notesDatabaseRequest),
		notesBindings: make(map[string]*iamv1.AccessBinding)}
	for _, input := range []struct{ kind, id string }{{"database", f.source}, {"secret", notesFixtureSecret}, {"config", notesFixtureConfig}} {
		grant := ioriclient.WorkloadProjectGrant(adminProjectFixtureID, base.account.Id, input.kind, input.id)
		binding := projectGrantRecoveryBinding(ids.NewID("acb"), grant)
		binding.GrantedByUserId = adminProjectUserID
		f.notesBindings[input.id] = binding
	}
	return f
}

func (f *notesRenderFixture) configureNotes() (profile, func()) {
	t := f.t
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) { f.serveNotes(w, r, false) })
	kaname := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) { f.serveNotes(w, r, true) })
	auth := configureDirectKanameProfile(t, kaname)
	p := auth.profile
	p.APIURL, p.Audience = server.URL, server.URL
	p.Registration.WorkloadFederation = &workloadFederationProfile{ClusterID: appOnboardingTestCluster, OIDCIssuer: appOnboardingTestIssuer,
		PublicKeyFile: p.Keys[0].PEMFile, VaultAudience: appOnboardingTestAudience, TTLSeconds: 3600}
	return p, func() {
		t.Helper()
		primaryPath, err := credentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		registrationPath, err := registrationCredentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		vaultPath, err := vaultCredentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		native, err := p.registrationLoginProfile()
		if err != nil {
			t.Fatal(err)
		}
		vault, err := p.vaultLoginProfile()
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.primary = auth.save(t, primaryPath, p, adminProjectUserID, adminProjectAccount, "2", p.Audience, auth.expires)
		f.registration = auth.save(t, registrationPath, native, adminProjectUserID, adminProjectAccount, "2", native.Audience, auth.expires)
		f.vault = auth.save(t, vaultPath, vault, adminProjectUserID, adminProjectAccount, "2", vault.Audience, auth.expires)
	}
}

func (f *notesRenderFixture) serveNotes(w http.ResponseWriter, r *http.Request, kaname bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	bearer := f.primary
	if kaname {
		bearer = f.registration
	}
	if bearer == "" || r.Header.Get("Authorization") != "Bearer "+bearer ||
		r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" || r.Header.Get("Cookie") != "" {
		f.t.Error("Notes used the wrong public credential")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if kaname {
		f.serveNotesKaname(w, r)
		return
	}
	f.serveNotesIori(w, r)
}

func (f *notesRenderFixture) serveNotesKaname(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
		f.t.Error("Notes rendering attempted a Kaname write or sent a Vault bearer")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/iam/v1/projects/" + adminProjectFixtureID + "/ioriGrants":
		lookup, ok := ioriclient.ParseWorkloadGrantLookup(adminProjectFixtureID, r.URL.RawQuery)
		id := lookup.Grant.Targets
		if !ok || len(id) != 1 || lookup.Subject != adminProjectSubject || lookup.Grant.Subject.GetId() != f.account.Id ||
			f.notesBindings[id[0].GetId()] == nil || !lookup.LiveBinding(f.notesBindings[id[0].GetId()]) {
			f.t.Error("a workload lookup escaped the exact scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"bindingId":%q}`, f.notesBindings[id[0].GetId()].Id)
	case "/iam/v1/childRegistrations/iori/database/" + f.source:
		query := r.URL.Query()
		if query.Get("account_id") != adminProjectAccount || query.Get("project_id") != adminProjectFixtureID ||
			query.Get("application_id") != reservationApp || query.Get("environment_id") != reservationEnv ||
			query.Get("service_account_id") != f.account.Id || query.Get("access_binding_id") != f.notesBindings[f.source].Id {
			f.t.Error("database version read escaped the exact enrollment, order, or grant")
		}
		fmt.Fprintf(w, `{"sourceId":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q,
			"serviceAccountId":%q,"accessBindingId":%q,"version":%q}`, f.source, adminProjectAccount, adminProjectFixtureID,
			reservationApp, reservationEnv, f.account.Id, f.notesBindings[f.source].Id, f.created.Format(time.RFC3339Nano))
	default:
		for id, current := range f.notesBindings {
			if r.URL.Path == "/iam/v1/accessBindings/"+current.Id {
				binding := proto.CloneOf(current)
				if id == notesFixtureConfig && f.revoked {
					binding.Status, binding.RevokedAt = iamv1.AccessBinding_REVOKED, timestamppb.Now()
				}
				_, _ = w.Write(projectGrantRecoveryJSON(f.t, binding))
				return
			}
		}
		f.serveOnboardingKaname(w, r)
	}
}

func (f *notesRenderFixture) serveNotesIori(w http.ResponseWriter, r *http.Request) {
	if f.serveExtraIori != nil && f.serveExtraIori(w, r) {
		return
	}
	env := &ioriv1.Environment{Id: reservationEnv, AccountId: adminProjectAccount, ProjectId: adminProjectFixtureID,
		ApplicationId: reservationApp, Name: firstApplyTestName, Registration: "confirmed", CreatedAt: timestamppb.New(f.created)}
	view := &ioriv1.EnvironmentView{Environment: env, SpecState: proto.String("absent"), WritePrecondition: proto.String(firstApplyTestCAS)}
	if f.count["order saved"] == 1 {
		view.SpecState = proto.String("present")
		view.Current = &ioriv1.SpecSnapshot{Revision: 1, SpecDigest: f.order.Digest, NormalizationVersion: spec.Version4,
			Spec: f.order.Spec, CreatedAt: timestamppb.New(f.created)}
		view.DatabaseOrderTargets = []*ioriv1.DatabaseOrderTarget{{RequestId: notesDatabaseRequest, SourceId: f.source}}
		if f.duplicateTarget {
			view.DatabaseOrderTargets = append(view.DatabaseOrderTargets, view.DatabaseOrderTargets[0])
		}
	}
	usesVault := r.Method == http.MethodPost && r.URL.Path == firstApplyTestPath+":validateSpec" && view.Current != nil
	vault := r.Header.Get(wirejson.VaultAuthorizationHeader)
	if (usesVault && vault != "Bearer "+f.vault) || (!usesVault && vault != "") {
		f.t.Error("render used the wrong Vault credential or sought values")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /iori/v1/environments":
		if r.URL.Query().Get("applicationId") != reservationApp || r.URL.Query().Get("filter") != `name="staging"` {
			f.t.Error("render did not scope the exact name to the selected App")
		}
		_, _ = w.Write(projectGrantRecoveryJSON(f.t, &ioriv1.ListEnvironmentsResponse{Environments: []*ioriv1.Environment{env}}))
	case "GET " + firstApplyTestPath:
		_, _ = w.Write(projectGrantRecoveryJSON(f.t, view))
	case "GET " + firstApplyTestPath + "/controllerAssignment":
		fmt.Fprintf(w, `{"address":%s,"state":"active","lastGeneration":"1","active":{"generation":"1","controllerSubjectId":%q,"requestedAt":%q,"activatedAt":%q},
			"planState":"usable","protectedTargetsDigest":%q}`, f.address, adminProjectControl, firstApplyTestTime, firstApplyTestTime, firstApplyTestDigest)
	case "GET " + firstApplyTestPath + "/databaseRequests/" + notesDatabaseRequest + "/status":
		reason := dborderstatus.WaitingForPostgreSQL
		if f.ready {
			reason = dborderstatus.PostgreSQLReady
		}
		phase, next := dborderstatus.Condition(reason)
		now := time.Now().UTC()
		until := now.Add(10 * time.Second)
		_ = json.NewEncoder(w).Encode(dborderstatus.Status{EnvironmentID: env.Id, RequestID: notesDatabaseRequest, SourceID: f.source,
			Class: spec.DatabaseClassPostgresSmall, Revision: 1, Phase: phase, Reason: reason, NextAction: next,
			EvaluatedAt: now, ObservedAt: &now, FreshUntil: &until})
	case "GET /iori/v1/configs/" + notesFixtureConfig, "GET /iori/v1/secrets/" + notesFixtureSecret:
		address := &ioriv1.EnvironmentAddress{AccountId: env.AccountId, ProjectId: env.ProjectId, ApplicationId: env.ApplicationId, EnvironmentId: env.Id}
		kind, id, version, key := "config", notesFixtureConfig, int64(3), "new_marker"
		if strings.Contains(r.URL.Path, "/secrets/") {
			kind, id, version, key = "secret", notesFixtureSecret, 5, "write_token"
		} else if f.foreignConfig {
			address.EnvironmentId = "ien-0123456789abcdefh"
		}
		if r.URL.RawQuery != "" {
			f.t.Error("render sought Vault values")
		}
		item := &ioriv1.VaultItemMetadata{Kind: kind, Id: id, Version: version, Keys: []string{key}, Address: address, Name: "notes",
			Registration: "registered", CreatedAt: timestamppb.New(f.created), UpdatedAt: timestamppb.New(f.created)}
		if kind == "config" {
			_, _ = w.Write(projectGrantRecoveryJSON(f.t, &ioriv1.GetConfigResponse{Config: item}))
		} else {
			_, _ = w.Write(projectGrantRecoveryJSON(f.t, item))
		}
	case "POST " + firstApplyTestPath + ":validateSpec":
		body, _ := io.ReadAll(r.Body)
		var input ioriv1.ApplicationSpec
		if protojson.Unmarshal(body, &input) != nil || r.Header.Get("Idempotency-Key") != "" {
			f.t.Error("renderer did not call read-only spec validation")
		}
		if view.Current == nil {
			if !proto.Equal(&input, f.order.Spec) {
				f.t.Error("order preview differs from the single suspended Notes order")
			}
			if f.orderImageUnavailable {
				w.WriteHeader(http.StatusBadRequest)
				failure := apierror.Field(codes.FailedPrecondition, "IMAGE_UNAVAILABLE_TO_TARGET", "/components/0/image",
					"NOT_AVAILABLE", "private-server-message")
				_, _ = w.Write(projectGrantRecoveryJSON(f.t, status.Convert(failure).Proto()))
				return
			}
		} else {
			f.count["application validated"]++
			for _, binding := range input.GetComponents()[0].GetBindings() {
				if binding.GetKind() == "config" && binding.GetRef().GetVersion() == "1" {
					w.WriteHeader(http.StatusBadRequest)
					failure := apierror.Field(codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET", "/components/0/bindings/0",
						"NOT_AVAILABLE", "private-server-message")
					_, _ = w.Write(projectGrantRecoveryJSON(f.t, status.Convert(failure).Proto()))
					return
				}
			}
			f.revoked = f.revokeOnValidate
			f.duplicateTarget = f.duplicateOnValidate
		}
		normalized, err := spec.NormalizeV1(&input, spec.Version4)
		if err != nil {
			f.t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write(projectGrantRecoveryJSON(f.t, &ioriv1.ValidateSpecReply{Valid: proto.Bool(true), NormalizationVersion: spec.Version4, Spec: normalized.Spec}))
	case "POST " + firstApplyTestPath + ":replaceSpec":
		body, _ := io.ReadAll(r.Body)
		var input ioriv1.ReplaceSpecInput
		if protojson.Unmarshal(body, &input) != nil || input.GetWritePrecondition() != firstApplyTestCAS || !proto.Equal(input.GetSpec(), f.order.Spec) ||
			f.mutation("order saved", r, body) != 1 {
			f.t.Error("only the explicitly applied empty-env order may be saved")
		}
		fmt.Fprint(w, f.replace)
	default:
		if r.Method != http.MethodGet {
			f.t.Error("Notes rendering attempted an unexpected write")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.serveOnboardingIori(w, r)
	}
}
