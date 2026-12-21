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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	firstApplyTestName    = "staging"
	firstApplyTestApp     = "api"
	firstApplyTestTime    = "2026-12-20T00:00:00Z"
	firstApplyTestVersion = "2026-12-20T00:00:00.123456Z"
	firstApplyTestPath    = "/iori/v1/environments/" + reservationEnv
	firstApplyTestCAS     = "private-original-precondition"
	firstApplyTestArg     = "private-manifest-argument"
	firstApplyTestDigest  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	firstApplyTestSpec    = `{"schemaVersion":"1","components":[{"componentId":"worker","kind":"worker","image":"zot.test/apps/api@` +
		firstApplyTestDigest + `","replicas":1,"args":{"values":["` + firstApplyTestArg + `"]}}]}`
	firstApplyTestManifest = "apiVersion: iori.kacho.cloud/v1\nkind: EnvironmentDeployment\nmetadata:\n  application: api\n  name: staging\nspec: " + firstApplyTestSpec + "\n"
)

func TestFirstApplyManifestAndArguments(t *testing.T) {
	var help, diag bytes.Buffer
	if code := showHelp([]string{"apply"}, attachedConsoleHelp, &help, &diag); code != 0 ||
		!strings.Contains(help.String(), "apply -f MANIFEST (--plan | --confirm-grant PLAN)") ||
		!strings.Contains(help.String(), "apply env/ENV_ID -f FILE") {
		t.Fatal("attached help does not document both apply forms")
	}
	for _, args := range [][]string{
		{"apply", "-f", "test.yaml"},
		{"apply", "-f", "test.yaml", "--plan=false"},
		{"apply", "-f", "test.yaml", "--confirm-grant="},
		{"apply", "env/" + reservationEnv, "-f", "test.yaml", "--plan"},
		{"apply", "-f", "test.yaml", "--plan", "--confirm-grant", strings.Repeat("a", 64)},
		{"deploy", "-f", "test.yaml"},
		{"apply", "-f", "test.yaml", "--if-revision", "1"},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Fatalf("accepted incompatible args %v", args)
		}
	}
	for _, sample := range []struct {
		args []string
		want string
	}{
		{[]string{"apply", "--plan", "-f", "test.yaml"}, "apply first"},
		{[]string{"apply", "-f", "test.yaml", "env/" + reservationEnv, "--if-empty"}, "deploy"},
	} {
		if cmd, err := parseCommand(sample.args); err != nil || cmd.name != sample.want {
			t.Fatalf("unexpected command for %v: %s, %v", sample.args, cmd.name, err)
		}
	}
	path := filepath.Join(protectedFixtureDir(t), "first.yaml")
	for _, invalid := range []string{
		firstApplyTestSpec,
		strings.Replace(firstApplyTestManifest, "name: staging", "name: staging\n  id: "+reservationEnv, 1),
		strings.Replace(firstApplyTestManifest, "name: staging", "name: staging\n  name: other", 1),
		strings.Replace(firstApplyTestManifest, `"replicas":1`, `"replicas":1,"suspended":true`, 1),
		firstApplyTestManifest + "---\n" + firstApplyTestManifest,
	} {
		writeFixture(t, path, []byte(invalid))
		if _, err := readEnvironmentDeployment(path); err == nil || strings.Contains(err.Error(), firstApplyTestArg) {
			t.Fatal("accepted invalid manifest or exposed declaration text")
		}
	}
	writeFixture(t, path, []byte(firstApplyTestManifest))
	if m, err := readEnvironmentDeployment(path); err != nil || m.environment != firstApplyTestName || m.application != firstApplyTestApp {
		t.Fatalf("first deployment did not parse: %v", err)
	}
}

func TestFirstApplyMigrationRequiresSeparateApprovalBeforeReservation(t *testing.T) {
	path := filepath.Join(protectedFixtureDir(t), "migration.yaml")
	manifest := strings.Replace(firstApplyTestManifest, firstApplyTestSpec, string(copyMigrationFixture(t).JSON), 1)
	writeFixture(t, path, []byte(manifest))
	if _, err := readEnvironmentDeployment(path); err == nil || !strings.Contains(err.Error(), "databaseMigration needs a separate approval") {
		t.Fatalf("first deployment of a migration Job produced %v", err)
	}
}

func TestFirstApplyThroughAttachedAdminRecoversExactWrites(t *testing.T) {
	f := newFirstApplyFixture(t)
	profile, signIn := configureFirstDeploymentAdmin(t, f, nil)
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	login := func() string {
		signIn()
		return "put first.yaml\n" + firstApplyTestManifest + ".\n"
	}
	const choose = "context use --project project/" + adminProjectFixtureID + "\n"
	const preview = "apply -f first.yaml --plan\n"
	count := func(stage string) int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.count[stage]
	}
	assertOutput := func(stdout, stderr string) {
		t.Helper()
		if (stdout == "" && out.Len() != 0) || !strings.Contains(out.String(), stdout) || !strings.Contains(diag.String(), stderr) {
			t.Fatalf("unexpected output, wanted %q / %q: %q / %q", stdout, stderr, &out, &diag)
		}
		for _, sensitive := range []string{f.primary, f.registration, firstApplyTestArg, firstApplyTestCAS, "private-server-error"} {
			if strings.Contains(out.String(), sensitive) || strings.Contains(diag.String(), sensitive) {
				t.Fatal("admin exposed private request or server text")
			}
		}
		out.Reset()
		diag.Reset()
	}
	var confirmed string
	script := firstApplyScript{steps: []func() string{
		login,
		func() string { return preview },
		func() string {
			assertOutput("", "Select a project with context use")
			return choose + preview
		},
		func() string {
			const prefix = "apply -f first.yaml --confirm-grant "
			_, suffix, ok := strings.Cut(out.String(), prefix)
			if !ok || count("reserve") != 0 || count("grant") != 0 {
				t.Fatal("the plan did not produce a confirmation without mutating")
			}
			confirmed = prefix + strings.TrimSpace(suffix) + "\n"
			assertOutput("Grant iori.operator to user/"+adminProjectUserID, "")
			return prefix + strings.Repeat("a", 64) + "\n"
		},
		func() string {
			assertOutput("", "confirmation is for a different manifest")
			if count("reserve") != 0 {
				t.Fatal("a different confirmation reserved an environment")
			}
			changed := strings.Replace(firstApplyTestManifest, firstApplyTestArg, "changed-"+firstApplyTestArg, 1)
			return "put changed.yaml\n" + changed + ".\n" + strings.Replace(confirmed, "first.yaml", "changed.yaml", 1)
		},
		func() string {
			assertOutput("", "confirmation is for a different manifest")
			if count("reserve") != 0 {
				t.Fatal("a changed manifest used an old confirmation")
			}
			return confirmed
		},
		func() string {
			assertOutput("", "reserving the environment")
			return confirmed
		},
		func() string {
			assertOutput("", "For denied access, ask the project owner for this environment grant")
			if count("grant") != 0 || count("register") != 0 {
				t.Fatal("the rejected grant progressed")
			}
			return confirmed
		},
		func() string {
			assertOutput("", "checking the environment grants")
			return confirmed
		},
		func() string {
			assertOutput("", "earlier grant outcome is unknown")
			if count("grant") != 1 || count("register") != 0 {
				t.Fatal("an invisible grant was repeated or accepted")
			}
			f.mu.Lock()
			f.operatorVisible = true
			f.mu.Unlock()
			return confirmed
		},
		func() string {
			assertOutput("", "requesting the first controller assignment")
			return confirmed
		},
		func() string {
			assertOutput("", "saving revision 1")
			return confirmed
		},
		func() string {
			assertOutput("Revision 1 saved", "waiting for revision readiness")
			return confirmed
		},
		func() string {
			assertOutput("ready", "")
			return "exit\n"
		},
	}}
	if code := adminSession(ctx, root, profile, &script, &out, &diag); code != 0 {
		t.Fatalf("admin console exited with %d", code)
	}
	f.mu.Lock()
	f.newSession = true
	f.mu.Unlock()
	reconnect := firstApplyScript{steps: []func() string{login, func() string { return choose + confirmed + "exit\n" }}}
	if code := adminSession(ctx, root, profile, &reconnect, &out, &diag); code != 6 ||
		!strings.Contains(diag.String(), "NAME_CONFLICT") || count("nameConflict") != 1 {
		t.Fatalf("new session adopted the occupied name or missed its conflict, exit=%d", code)
	}
	for stage, want := range map[string]int{"reserve": 2, "grant": 2, "register": 1, "assign": 2, "replace": 2, "status": 2} {
		if got := count(stage); got != want {
			t.Errorf("%s made %d requests, want %d", stage, got, want)
		}
	}
	if dirs, err := os.ReadDir(root); err != nil || len(dirs) != 0 {
		t.Fatal("the console left its private workspace behind")
	}
}

func TestFirstJobDeploymentThroughAttachedAdmin(t *testing.T) {
	for _, scenario := range []string{"apply", "copy", "json", "changed-revision", "changed-after-assignment", "foreign-receipt", "legacy-assignment", "assignment-race"} {
		t.Run(scenario, func(t *testing.T) {
			testFirstJobDeployment(t, scenario)
		})
	}
}

func testFirstJobDeployment(t *testing.T, scenario string) {
	t.Helper()
	f := newFirstApplyFixture(t)
	f.operatorVisible = true
	f.count["grantDenied"] = 1
	f.jobRevision = 1
	f.legacyAssignment = scenario == "legacy-assignment"
	f.assignmentRace = scenario == "assignment-race"
	f.cleanJob = scenario == "json"
	declaration := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "refresh", Kind: "job", RunKey: proto.String("new-run"),
		Image: "zot.test/apps/api@" + firstApplyTestDigest, Args: &ioriv1.StringValues{Values: []string{firstApplyTestArg}},
	}}}
	var err error
	f.job, err = spec.NormalizeV1(declaration, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	source := proto.CloneOf(declaration)
	source.Components[0].RunKey = proto.String("original-run")
	original, err := spec.NormalizeV1(source, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "foreign-receipt" {
		f.replace = strings.Replace(f.replace, `"principalId":"`+adminProjectUserID+`"`, `"principalId":"other-user"`, 1)
	}
	profile, signIn := configureFirstDeploymentAdmin(t, f, func(w http.ResponseWriter, r *http.Request) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /iori/v1/applications/" + reservationApp:
			fmt.Fprintf(w, `{"id":%q,"accountId":%q,"projectId":%q,"name":"api","registration":"confirmed","createdAt":%q}`,
				reservationApp, adminProjectAccount, adminProjectFixtureID, firstApplyTestTime)
		case "GET " + copySourcePath:
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"source","registration":"confirmed","createdAt":%q},"specState":"restricted"}`,
				copySourceEnv, adminProjectAccount, adminProjectFixtureID, reservationApp, firstApplyTestTime)
		case "GET " + copySourcePath + "/specRevisions/5":
			fmt.Fprint(w, copyFixtureSnapshot(5, original))
		default:
			return false
		}
		return true
	})
	baseCommand := "apply -f first.yaml"
	manifest := strings.Replace(firstApplyTestManifest, firstApplyTestSpec, string(f.job.JSON), 1)
	setup := "put first.yaml\n" + manifest + ".\n"
	changed := "put changed.yaml\n" + strings.Replace(manifest, "new-run", "different-run", 1) + ".\n"
	oldFile, changedFile := "first.yaml", "changed.yaml"
	if scenario == "copy" {
		baseCommand = firstCopyTestCommand + " --reuse-image --copy-command --connections job.yaml"
		setup = "put job.yaml\ncomponents: [{componentId: refresh, runKey: new-run}]\n.\n"
		changed = strings.ReplaceAll(strings.ReplaceAll(setup, "job.yaml", "changed-job.yaml"), "new-run", "different-run")
		oldFile, changedFile = "job.yaml", "changed-job.yaml"
	}
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	count := func(stage string) int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.count[stage]
	}
	assertNoAssignment := func() {
		t.Helper()
		state, err := ioriStateDir()
		if err != nil {
			t.Fatal(err)
		}
		paths, err := filepath.Glob(filepath.Join(state, "apply-*-assignment.json"))
		if err != nil || len(paths) != 0 || count("assign") != 0 || count("status") != 0 {
			t.Fatal("first Job requested, journaled or waited for an assignment before verifying revision 1")
		}
	}
	assertOutput := func(stdout, stderr string) {
		t.Helper()
		if (stdout == "" && out.Len() != 0) || !strings.Contains(out.String(), stdout) || !strings.Contains(diag.String(), stderr) {
			t.Fatalf("wanted %q / %q and received %q / %q", stdout, stderr, &out, &diag)
		}
		out.Reset()
		diag.Reset()
	}
	var confirmed string
	script := firstApplyScript{steps: []func() string{
		func() string {
			signIn()
			return setup + "context use --project project/" + adminProjectFixtureID + "\n" + baseCommand + " --plan\n"
		},
		func() string {
			prefix := baseCommand + " --confirm-grant "
			_, token, ok := strings.Cut(out.String(), prefix)
			if !ok || count("reserve") != 0 {
				t.Fatal("the planned Job did not produce a read-only confirmation")
			}
			confirmed = prefix + strings.TrimSpace(token) + "\n"
			assertOutput("save Job revision 1, request controller generation 1", "")
			return confirmed
		},
		func() string {
			assertOutput("", "reserving the environment")
			return confirmed
		},
	}}
	if f.cleanJob {
		script.steps = []func() string{
			func() string {
				signIn()
				return setup + "context use --project project/" + adminProjectFixtureID + "\n"
			},
			func() string {
				out.Reset()
				diag.Reset()
				return baseCommand + " --plan -o json\n"
			},
			func() string {
				var plan struct {
					Confirmation string `json:"confirmGrant"`
				}
				if err := json.Unmarshal(out.Bytes(), &plan); err != nil || len(plan.Confirmation) != 64 || count("reserve") != 0 {
					t.Fatalf("invalid read-only JSON plan %q, %v", out.String(), err)
				}
				confirmed = baseCommand + " --confirm-grant " + plan.Confirmation + " --timeout 600s -o json\n"
				out.Reset()
				diag.Reset()
				return confirmed
			},
		}
		for attempt := range 2 {
			script.steps = append(script.steps, func() string {
				want := fmt.Sprintf(`{"environmentId":%q,"operationId":%q,"revision":1,"state":"ready","result":"ready"}`, reservationEnv, f.specID)
				receipt := "Iori accepted operation " + f.specID + " for environment " + reservationEnv + " at revision 1."
				saved, assigned := strings.Index(diag.String(), receipt), strings.Index(diag.String(), "-assignment.json")
				if strings.TrimSpace(out.String()) != want || saved < 0 || (attempt == 0 && assigned <= saved) ||
					(attempt == 1 && strings.Contains(diag.String(), "Iori intent file")) || strings.Contains(diag.String(), "Revision 1 is ready.") {
					t.Fatalf("unexpected Job console output on attempt %d: %q / %q", attempt, out.String(), diag.String())
				}
				out.Reset()
				diag.Reset()
				if attempt == 0 {
					return confirmed
				}
				return "exit\n"
			})
		}
	} else if scenario == "assignment-race" {
		for attempt := range 2 {
			script.steps = append(script.steps, func() string {
				if count("raced") != 1 || strings.Contains(diag.String(), "Repeat the confirmed") {
					t.Fatal("a terminal placement conflict must not resubmit the first Job")
				}
				assertOutput("", "Inspect the assignment with get assignment")
				assertNoAssignment()
				if attempt == 0 {
					return confirmed
				}
				return "exit\n"
			})
		}
	} else if scenario == "legacy-assignment" {
		script.steps = append(script.steps, func() string {
			assertOutput("", "The Job environment already has a controller assignment")
			assertNoAssignment()
			if count("replace") != 0 {
				t.Fatal("the Job was written after initial workload placement")
			}
			return "exit\n"
		})
	} else {
		script.steps = append(script.steps, func() string {
			assertOutput("", "saving revision 1")
			assertNoAssignment()
			if count("replace") != 1 {
				t.Fatal("expected one accepted write with a lost reply")
			}
			switch scenario {
			case "changed-revision":
				f.mu.Lock()
				f.jobRevision = 2
				f.mu.Unlock()
				return confirmed
			case "foreign-receipt":
				return confirmed
			default:
				return changed + strings.Replace(confirmed, oldFile, changedFile, 1)
			}
		})
		switch scenario {
		case "changed-revision", "foreign-receipt":
			script.steps = append(script.steps, func() string {
				diagnostic := "The current declaration differs from the confirmed first Job revision"
				if scenario == "foreign-receipt" {
					diagnostic = "The revision receipt did not confirm this user's first deployment"
				}
				assertOutput("", diagnostic)
				assertNoAssignment()
				return "exit\n"
			})
		default:
			script.steps = append(script.steps, func() string {
				assertOutput("", "confirmation")
				assertNoAssignment()
				return confirmed
			}, func() string {
				receipt := "Iori accepted operation " + f.specID + " for environment " + reservationEnv + " at revision 1."
				if saved, assigned := strings.Index(diag.String(), receipt), strings.Index(diag.String(), "-assignment.json"); saved < 0 || assigned <= saved {
					t.Fatal("the non-interactive console must report the verified Job operation before the assignment")
				}
				assertOutput("", "requesting the first controller assignment for the saved Job")
				if count("replace") != 2 || count("assign") != 1 || count("status") != 0 {
					t.Fatal("readiness advanced without recovering the assignment receipt")
				}
				if scenario == "changed-after-assignment" {
					f.mu.Lock()
					f.jobRevision = 2
					f.mu.Unlock()
				}
				return confirmed
			}, func() string {
				if scenario == "changed-after-assignment" {
					assertOutput("", "The current declaration differs from the confirmed first Job revision")
					if count("assign") != 2 || count("status") != 0 {
						t.Fatal("changed Job must recover the exact assignment before reporting the conflict")
					}
					return confirmed
				}
				assertOutput("Revision 1 saved", "waiting for revision readiness")
				return confirmed
			}, func() string {
				if scenario == "changed-after-assignment" {
					assertOutput("", "The current declaration differs from the confirmed first Job revision")
					if count("assignOperation") != 1 || count("assign") != 2 || count("status") != 0 {
						t.Fatal("confirmed assignment should be read by ID without resubmitting the Job")
					}
				} else {
					assertOutput("ready", "Iori accepted operation "+f.specID+" for environment "+reservationEnv+" at revision 1.")
				}
				return "exit\n"
			})
		}
	}
	wantCode := 6
	if scenario == "apply" || scenario == "copy" || f.cleanJob {
		wantCode = 0
	}
	if code := adminSession(ctx, root, profile, &script, &out, &diag); code != wantCode {
		t.Fatalf("admin Job deployment exited with %d, want %d: %s", code, wantCode, &diag)
	}
	if wantCode == 0 {
		expected := map[string]int{"replace": 2, "replaceOperation": 2, "assign": 2, "assignOperation": 1, "status": 2}
		if f.cleanJob {
			expected = map[string]int{"reserve": 1, "replace": 1, "replaceOperation": 1, "assign": 1, "assignOperation": 1, "status": 2}
		}
		for stage, want := range expected {
			if got := count(stage); got != want {
				t.Errorf("%s made %d requests, want %d", stage, got, want)
			}
		}
	}
}

func configureFirstDeploymentAdmin(t *testing.T, f *firstApplyFixture, read func(http.ResponseWriter, *http.Request) bool) (profile, func()) {
	t.Helper()
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) { f.serve(w, r, false, read) })
	kaname := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) { f.serve(w, r, true, nil) })
	fixture := configureDirectKanameProfile(t, kaname)
	fixture.profile.APIURL, fixture.profile.Audience = server.URL, server.URL
	fixture.profile.Registration.GrantAccounts = ioriclient.ProjectGrantAccounts{
		ReaderID: adminProjectReader, ControllerID: adminProjectControl,
	}
	return fixture.profile, func() {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		path, err := credentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		f.primary = fixture.save(t, path, fixture.profile, adminProjectUserID, adminProjectAccount, "2", server.URL, fixture.expires)
		path, err = registrationCredentialPath("default")
		if err != nil {
			t.Fatal(err)
		}
		native, err := fixture.profile.registrationLoginProfile()
		if err != nil {
			t.Fatal(err)
		}
		f.registration = fixture.save(t, path, native, adminProjectUserID, adminProjectAccount, "2", kaname.URL, fixture.expires)
	}
}

type firstApplyScript struct {
	steps []func() string
	input strings.Reader
}

func (s *firstApplyScript) Read(p []byte) (int, error) {
	if s.input.Len() == 0 {
		if len(s.steps) == 0 {
			return 0, io.EOF
		}
		s.input.Reset(s.steps[0]())
		s.steps = s.steps[1:]
	}
	return s.input.Read(p)
}

type firstApplyFixture struct {
	t                            *testing.T
	mu                           sync.Mutex
	count                        map[string]int
	keys, bodies                 map[string]string
	primary, registration        string
	reserveID, assignID, specID  string
	confirmationID               string
	address, reservation, assign string
	confirm, replace             string
	operatorVisible              bool
	newSession                   bool
	job                          spec.Normalized
	jobRevision                  int
	legacyAssignment             bool
	assignmentRace               bool
	cleanJob                     bool
	bindings                     []*iamv1.AccessBinding
	grantOperations              []*operation.Operation
}

func newFirstApplyFixture(t *testing.T) *firstApplyFixture {
	t.Helper()
	f := &firstApplyFixture{t: t, count: make(map[string]int), keys: make(map[string]string), bodies: make(map[string]string),
		reserveID: ids.NewID("ior"), assignID: ids.NewID("ior"), specID: ids.NewID("ior"), confirmationID: ids.NewID("ior")}
	f.address = fmt.Sprintf(`{"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q}`,
		adminProjectAccount, adminProjectFixtureID, reservationApp, reservationEnv)
	ior := func(id, receiptKind, fields string) string {
		return fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,
			"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.%s","committedAt":%q,%s}}`,
			id, firstApplyTestTime, firstApplyTestTime, adminProjectUserID, adminProjectUserID, receiptKind, firstApplyTestTime, fields)
	}
	f.confirm = ior(f.confirmationID, "RegistrationReceipt", `"result":"confirmed","address":`+f.address)
	f.assign = ior(f.assignID, "AssignmentReceipt", `"result":"requested","generation":"1","address":`+f.address)
	f.replace = ior(f.specID, "ReplaceSpecReceipt", `"result":"saved","revision":"1","address":`+f.address)
	f.reservation = ior(f.reserveID, "EnvironmentReservationReceipt", `"environment":`+f.address+`,"recoveryProfile":%q`)
	for _, grant := range adminProjectEnvironmentGrants(adminProjectFixtureID, reservationEnv, adminProjectUserID, adminProjectControl) {
		binding := &iamv1.AccessBinding{
			Id: ids.NewID("acb"), Status: iamv1.AccessBinding_ACTIVE, ScopeId: grant.ProjectID, ScopeType: "iam.project",
			RoleId: grant.RoleID, Subjects: []*iamv1.Subject{grant.Subject}, GrantedByUserId: adminProjectUserID,
			Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
		}
		metadata, _ := anypb.New(&iamv1.CreateAccessBindingMetadata{AccessBindingId: binding.Id})
		result, _ := anypb.New(binding)
		op := &operation.Operation{Id: ids.NewID("iop"), PrincipalType: "user", PrincipalId: adminProjectUserID, CreatedBy: adminProjectUserID,
			Metadata: metadata, Done: true, Result: &operation.Operation_Response{Response: result}}
		f.bindings = append(f.bindings, binding)
		f.grantOperations = append(f.grantOperations, op)
	}
	return f
}

func (f *firstApplyFixture) serve(w http.ResponseWriter, r *http.Request, registrationOrigin bool, read func(http.ResponseWriter, *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path
	kaname := strings.HasPrefix(path, "/iam/") || strings.HasPrefix(path, "/operations/iop")
	bearer := f.primary
	if kaname {
		bearer = f.registration
	}
	if registrationOrigin != kaname || bearer == "" || r.Header.Get("Authorization") != "Bearer "+bearer || r.Header.Get("Cookie") != "" ||
		r.Header.Get("X-Iori-Vault-Authorization") != "" || r.Header.Get("X-Iori-Registration-Authorization") != "" {
		f.t.Error("request changed its authenticated audience")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if kaname {
		f.serveKaname(w, r)
		return
	}
	if read != nil && read(w, r) {
		return
	}
	switch r.Method + " " + path {
	case "GET /iori/v1/applications":
		if r.URL.Query().Get("projectId") != adminProjectFixtureID {
			f.t.Error("catalog escaped the selected project")
		}
		fmt.Fprintf(w, `{"applications":[{"id":%q,"accountId":%q,"projectId":%q,"name":"api","registration":"confirmed","createdAt":%q}]}`,
			reservationApp, adminProjectAccount, adminProjectFixtureID, firstApplyTestTime)
	case "POST /iori/v1/environments":
		var request ioriclient.ReservationInput
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &request) != nil || request.ApplicationID != reservationApp || request.Name != firstApplyTestName ||
			!registrationrecovery.ValidProfile(request.RecoveryProfile) {
			f.t.Error("wrong named reservation")
		}
		if f.newSession {
			f.count["nameConflict"]++
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"code":6,"message":"private-server-error","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"NAME_CONFLICT"}]}`)
			return
		}
		if f.mutation("reserve", r, body) == 1 && !f.cleanJob {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprintf(w, f.reservation, request.RecoveryProfile)
	case "GET /operations/" + f.reserveID:
		var request ioriclient.ReservationInput
		_ = json.Unmarshal([]byte(f.bodies["reserve"]), &request)
		fmt.Fprintf(w, f.reservation, request.RecoveryProfile)
	case "POST " + firstApplyTestPath + ":confirmRegistration":
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"kanameSourceVersion":"`+firstApplyTestVersion+`"}` || f.count["register"] != 1 {
			f.t.Error("Iori confirmation did not follow exact Kaname registration")
		}
		f.mutation("confirm", r, body)
		fmt.Fprint(w, f.confirm)
	case "GET " + firstApplyTestPath:
		environment := strings.TrimSuffix(f.address, "}") + `,"id":"` + reservationEnv + `","name":"staging","registration":"confirmed"}`
		environment = strings.Replace(environment, `,"environmentId":"`+reservationEnv+`"`, "", 1)
		if f.count["replace"] == 0 {
			fmt.Fprintf(w, `{"environment":%s,"specState":"absent","writePrecondition":%q}`, environment, firstApplyTestCAS)
		} else if f.job.Spec != nil {
			f.count["jobSnapshot"]++
			fmt.Fprintf(w, `{"environment":%s,"specState":"present","writePrecondition":"newer-precondition","current":%s}`,
				environment, copyFixtureSnapshot(f.jobRevision, f.job))
		} else {
			fmt.Fprintf(w, `{"environment":%s,"specState":"present","writePrecondition":"newer-precondition","current":
				{"revision":"1","createdAt":%q,"specDigest":%q,"normalizationVersion":"3","spec":%s}}`,
				environment, firstApplyTestTime, firstApplyTestDigest, firstApplyTestSpec)
		}
	case "POST " + firstApplyTestPath + ":validateSpec":
		if f.count["confirm"] == 0 || f.count["replace"] != 0 {
			f.t.Error("validated without registration or retried validation after a possibly accepted commit")
		}
		declaration := firstApplyTestSpec
		if f.job.Spec != nil {
			declaration = string(f.job.JSON)
		}
		fmt.Fprintf(w, `{"valid":true,"normalizationVersion":"3","spec":%s}`, declaration)
	case "POST " + firstApplyTestPath + ":assignController":
		body, _ := io.ReadAll(r.Body)
		want := `{"controllerSubjectId":"` + adminProjectControl + `","expectedGeneration":"0"`
		if f.job.Spec != nil {
			want += `,"expectedSpecRevision":"1"`
		}
		if !bytes.Equal(body, []byte(want+"}")) || f.count["confirm"] == 0 {
			f.t.Error("assignment escaped the requested controller, generation or revision")
		}
		wantReplacePosts := 2
		if f.cleanJob {
			wantReplacePosts = 1
		}
		if f.job.Spec != nil && (f.count["replace"] != wantReplacePosts || f.count["jobSnapshot"] == 0 || (f.count["assign"] == 0 && f.jobRevision != 1) || f.legacyAssignment) {
			f.t.Error("assignment did not use the verified current first Job revision")
		}
		if f.mutation("assign", r, body) == 1 && !f.cleanJob {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, f.assign)
	case "GET /operations/" + f.assignID:
		f.count["assignOperation"]++
		fmt.Fprint(w, f.assign)
	case "GET " + firstApplyTestPath + "/controllerAssignment":
		if f.job.Spec != nil && f.count["assign"] == 0 && !f.legacyAssignment {
			fmt.Fprintf(w, `{"address":%s,"state":"not_requested","lastGeneration":"0"}`, f.address)
			return
		}
		fmt.Fprintf(w, `{"address":%s,"state":"pending_barrier","lastGeneration":"1","pending":{"generation":"1","controllerSubjectId":%q,"requestedAt":%q},
		"planState":"usable","protectedTargetsDigest":%q}`, f.address, adminProjectControl, firstApplyTestTime, firstApplyTestDigest)
	case "POST " + firstApplyTestPath + ":replaceSpec":
		body, _ := io.ReadAll(r.Body)
		wantAssignmentPosts := 2
		if f.job.Spec != nil {
			wantAssignmentPosts = 0
			input := new(ioriv1.ReplaceSpecInput)
			if protojson.Unmarshal(body, input) != nil || !proto.Equal(input.GetSpec(), f.job.Spec) {
				f.t.Error("Job write did not preserve the confirmed declaration and run key")
			}
		}
		if f.count["assign"] != wantAssignmentPosts || !bytes.Contains(body, []byte(firstApplyTestCAS)) || !bytes.Contains(body, []byte(firstApplyTestArg)) {
			f.t.Error("the write lost the exact empty precondition or declaration")
		}
		if f.assignmentRace {
			f.count["raced"]++
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"code":10,"message":"private-server-error","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"ASSIGNMENT_CONFLICT"}]}`)
			return
		}
		if f.mutation("replace", r, body) == 1 && !f.cleanJob {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, f.replace)
	case "GET /operations/" + f.specID:
		f.count["replaceOperation"]++
		fmt.Fprint(w, f.replace)
	case "GET " + firstApplyTestPath + "/status":
		if r.URL.Query().Get("revision") != "1" {
			f.t.Error("status read did not pin the new revision")
		}
		f.count["status"]++
		if f.count["status"] == 1 && !f.cleanJob {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"code":7,"message":"private-server-error"}`)
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		component, kind, state, completion := "worker", "worker", "ready", ""
		if f.job.Spec != nil {
			job := f.job.Spec.GetComponents()[0]
			component, kind, state = job.GetComponentId(), job.GetKind(), "succeeded"
			completion = fmt.Sprintf(`,"runKey":%q,"jobCompletedAt":%q`, job.GetRunKey(), now.Format(time.RFC3339))
		}
		observation := fmt.Sprintf(`{"specRevision":"1","assignmentGeneration":"1","observedAt":%q,"receivedAt":%q,"reportOperationId":%q,
		"reportRequestId":"7da47b89-bd70-40a5-bb62-e33eaa37807a","readyComponents":[%q],"components":[{"componentId":%q,
		"kind":%q,"state":%q,"expectedImageDigest":%q,"observedImages":[{"imageDigest":%q,"runtimeImageDigest":%q}]%s}]}`,
			now.Format(time.RFC3339), now.Format(time.RFC3339), f.specID, component, component, kind, state,
			firstApplyTestDigest, firstApplyTestDigest, firstApplyTestDigest, completion)
		fmt.Fprintf(w, `{"address":%s,"revision":"1","desiredRevision":"1","evaluatedAt":%q,"state":"ready","result":"ready",
		"nextAction":"none","pendingRouteRetirements":0,"currentAssignmentGeneration":"1","freshUntil":%q,
		"lastObservation":%s,"lastVerified":%s,"diagnostics":[]}`,
			f.address, now.Format(time.RFC3339), now.Add(time.Minute).Format(time.RFC3339), observation, observation)
	default:
		f.t.Errorf("unexpected Iori route %s %s", r.Method, path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *firstApplyFixture) mutation(stage string, r *http.Request, body []byte) int {
	f.count[stage]++
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		f.t.Error("missing Iori mutation key")
	}
	if f.count[stage] == 1 {
		f.keys[stage], f.bodies[stage] = key, string(body)
	}
	if f.keys[stage] != key || f.bodies[stage] != string(body) {
		f.t.Errorf("%s changed the original idempotency key or body", stage)
	}
	return f.count[stage]
}

func (f *firstApplyFixture) serveKaname(w http.ResponseWriter, r *http.Request) {
	const bindingPath = "/iam/v1/accessBindings"
	switch r.Method + " " + r.URL.Path {
	case "GET /iam/v1/me":
		fmt.Fprintf(w, `{"subject":%q,"userId":%q,"accounts":[{"accountId":%q,"accountName":"Personal"}]}`,
			adminProjectSubject, adminProjectUserID, adminProjectAccount)
	case "GET /iam/v1/projects":
		fmt.Fprintf(w, `{"projects":[{"id":%q,"accountId":%q,"name":"project"}]}`, adminProjectFixtureID, adminProjectAccount)
	case "POST " + bindingPath:
		var request iamv1.CreateAccessBindingRequest
		body, _ := io.ReadAll(r.Body)
		if protojson.Unmarshal(body, &request) != nil || request.GetScopeId() != adminProjectFixtureID || request.GetScopeType() != "iam.project" ||
			len(request.GetSubjects()) != 1 || len(request.GetTarget().GetResources().GetResources()) != 1 {
			f.t.Error("wrong grant scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.count["grantDenied"] == 0 {
			f.count["grantDenied"]++
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"code":7,"message":"private-server-error"}`)
			return
		}
		i := f.count["grant"]
		f.count["grant"]++
		if i > 1 {
			f.t.Error("grant creation was repeated")
			w.WriteHeader(http.StatusConflict)
			return
		}
		binding := f.bindings[i]
		target := request.GetTarget().GetResources().GetResources()[0]
		if request.GetRoleId() != binding.GetRoleId() || request.GetSubjects()[0].GetId() != binding.GetSubjects()[0].GetId() ||
			target.GetType() != "iori.environment" || target.GetId() != reservationEnv {
			f.t.Error("grant exceeded the confirmed role, subject or environment")
		}
		if i == 0 {
			panic(http.ErrAbortHandler)
		}
		data, _ := protojson.Marshal(f.grantOperations[i])
		_, _ = w.Write(data)
	case "GET /iam/v1/projects/" + adminProjectFixtureID + "/ioriGrants":
		grants := make([]ioriclient.KanameProjectGrantDetails, 0, 1)
		if f.operatorVisible {
			binding := f.bindings[0]
			details, err := ioriclient.ProjectGrantDetails(binding, adminProjectFixtureID, binding.Id)
			if err != nil {
				f.t.Error(err)
			}
			grants = append(grants, details)
		}
		_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: grants})
	case "POST /iam/v1/childRegistrations:register":
		var ask iamv1.RegisterChildRequest
		body, _ := io.ReadAll(r.Body)
		if protojson.Unmarshal(body, &ask) != nil || ask.GetResourceType() != "iori.environment" || ask.GetResourceId() != reservationEnv ||
			ask.GetParentId() != reservationApp || ask.GetProjectId() != adminProjectFixtureID || f.count["grant"] != 2 || !f.operatorVisible {
			f.t.Error("child registration preceded the two exact grants or escaped the parent's scope")
		}
		f.count["register"]++
		fmt.Fprintf(w, `{"version":%q}`, firstApplyTestVersion)
	default:
		for i, op := range f.grantOperations {
			if r.Method == http.MethodGet && r.URL.Path == "/operations/"+op.Id {
				data, _ := protojson.Marshal(op)
				_, _ = w.Write(data)
				return
			}
			if r.Method == http.MethodGet && r.URL.Path == bindingPath+"/"+f.bindings[i].Id {
				data, _ := protojson.Marshal(f.bindings[i])
				_, _ = w.Write(data)
				return
			}
		}
		f.t.Errorf("unexpected Kaname route %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}
