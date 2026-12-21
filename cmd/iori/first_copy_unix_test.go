//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const firstCopyTestCommand = "copy env/" + copySourceEnv + " --revision 5 --to app/" + reservationApp + " --name " + firstApplyTestName

func TestFirstCopyOptionsAndDestinationChoices(t *testing.T) {
	var help, stderr bytes.Buffer
	if code := showHelp([]string{"copy"}, attachedConsoleHelp, &help, &stderr); code != 0 ||
		!strings.Contains(help.String(), "(--plan | --confirm-grant PLAN)") || !strings.Contains(help.String(), "--into env/DEST") ||
		!strings.Contains(help.String(), "Save revision 1 with deploy --if-empty, then request the first controller assignment") {
		t.Fatal("missing first copy or staged copy help")
	}
	for _, suffix := range []string{
		" --plan --into env/" + reservationEnv, " --plan --reserve-only", " --plan --if-revision 1",
		" --plan -o name", " --plan --confirm-grant " + strings.Repeat("a", 64), " --confirm-grant=", " --timeout 1m",
	} {
		if _, err := parseCommand(strings.Fields(firstCopyTestCommand + suffix)); err == nil {
			t.Errorf("accepted incompatible first copy options %q", suffix)
		}
	}
	if _, err := parseCommand(strings.Fields("copy app/" + copySourceApp + " --from-env env/" + copySourceEnv +
		" --revision 5 --to project/" + adminProjectFixtureID + " --name staging --plan")); err == nil {
		t.Fatal("offered first environment deployment for a new application")
	}
	caseDir := protectedFixtureDir(t)
	planCommand := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, caseDir)
	t.Setenv("IORI_PROFILE", "default")
	var out, diag bytes.Buffer
	if code := runAttachedAdminCommand(planCommand, strings.Fields(firstCopyTestCommand+" --plan --connections ../other-session.yaml"),
		&out, &diag); code != 2 || !strings.Contains(diag.String(), "current session only") {
		t.Fatal("first copy read a file outside the attached session")
	}

	revision := copySpecFixture(t)
	options := cliintent.Source{Copy: &cliintent.CopySource{}}
	if _, err := firstCopyDeclaration(revision.Spec, options, adminProjectAccount, reservationApp); err == nil ||
		!strings.Contains(err.Error(), "--reuse-image") || !strings.Contains(err.Error(), "--copy-command") {
		t.Fatal("source image or command was chosen without consent")
	}
	options.SpecPath = filepath.Join(caseDir, "connections.yaml")
	writeFixture(t, options.SpecPath, []byte("components:\n  - componentId: web\n    image: different.test/app@"+firstApplyTestDigest+
		"\n    command: {values: ['/new-server']}\n    args: {values: []}\n"))
	declaration, err := firstCopyDeclaration(revision.Spec, options, adminProjectAccount, reservationApp)
	if err != nil || len(declaration.GetComponents()) != 1 {
		t.Fatalf("could not use only explicit destination choices: %v", err)
	}
	component := declaration.Components[0]
	if component.GetCommand().GetValues()[0] != "/new-server" || len(component.GetArgs().GetValues()) != 0 ||
		component.GetImage() != "different.test/app@"+firstApplyTestDigest || component.GetReplicas() != 3 ||
		!proto.Equal(component.GetReadinessProbe(), revision.Spec.Components[0].GetReadinessProbe()) {
		t.Fatal("copy changed portable parameters or selected source fields despite explicit replacements")
	}
	for _, change := range []struct {
		field string
		set   func(*ioriv1.ApplicationSpec)
	}{
		{"PostgreSQL orders", func(s *ioriv1.ApplicationSpec) { s.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "source-db"}} }},
		{"Secret or Config bindings", func(s *ioriv1.ApplicationSpec) {
			s.Components[0].Bindings = []*ioriv1.EnvBinding{{Kind: "secret", EnvName: "TOKEN"}}
		}},
		{"explicit routes", func(s *ioriv1.ApplicationSpec) {
			s.Components[0].Route = &ioriv1.ExternalRef{}
		}},
	} {
		source := proto.CloneOf(revision.Spec)
		change.set(source)
		if _, err := firstCopyDeclaration(source, options, adminProjectAccount, reservationApp); err == nil ||
			!strings.Contains(err.Error(), change.field) || !strings.Contains(err.Error(), "copy --into") {
			t.Errorf("missing destination preparation guidance for %s", change.field)
		}
	}
}

func TestFirstCopyThroughAttachedAdminPinsSourceAndRecoversDestination(t *testing.T) {
	f := newFirstApplyFixture(t)
	f.operatorVisible = true
	f.count["grantDenied"] = 1
	original, err := decodeApplicationSpec([]byte(firstApplyTestSpec))
	if err != nil {
		t.Fatal(err)
	}
	history, err := spec.NormalizeV1(original, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	changed := proto.CloneOf(original)
	changed.Components[0].Replicas = proto.Int32(2)
	changedHistory, err := spec.NormalizeV1(changed, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	migration := copyMigrationFixture(t)
	var sourceMode string
	profile, signIn := configureFirstDeploymentAdmin(t, f, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/iori/v1/applications" {
			id, name := reservationApp, "api"
			switch r.URL.Query().Get("filter") {
			case `name="origin-app"`:
				id, name = copySourceApp, "origin-app"
			case `name="api"`:
			default:
				t.Error("copy did not use an exact application name")
			}
			if r.URL.Query().Get("projectId") != adminProjectFixtureID {
				t.Error("copy escaped the selected project")
			}
			fmt.Fprintf(w, `{"applications":[{"id":%q,"accountId":%q,"projectId":%q,"name":%q,"registration":"confirmed","createdAt":%q}]}`,
				id, adminProjectAccount, adminProjectFixtureID, name, firstApplyTestTime)
			return true
		}
		if r.Method == http.MethodGet && r.URL.Path == "/iori/v1/environments" {
			if r.URL.Query().Get("filter") != `name="source"` {
				t.Error("copy source lookup escaped the selected application or exact name")
			}
			if r.URL.Query().Get("applicationId") == reservationApp {
				f.count["otherAppLookup"]++
				fmt.Fprint(w, `{"environments":[]}`)
				return true
			}
			if r.URL.Query().Get("applicationId") != copySourceApp {
				t.Error("copy source lookup used an unrelated application")
			}
			f.count["sourceLookup"]++
			fmt.Fprintf(w, `{"environments":[{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"source","registration":"confirmed","createdAt":%q}]}`,
				copySourceEnv, adminProjectAccount, adminProjectFixtureID, copySourceApp, firstApplyTestTime)
			return true
		}
		if r.URL.Path == "/iori/v1/applications/"+reservationApp && r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"id":%q,"accountId":%q,"projectId":%q,"name":"api","registration":"confirmed","createdAt":%q}`,
				reservationApp, adminProjectAccount, adminProjectFixtureID, firstApplyTestTime)
			return true
		}
		if !strings.HasPrefix(r.URL.Path, copySourcePath) {
			return false
		}
		if r.Method != http.MethodGet || r.Header.Get("Idempotency-Key") != "" {
			t.Error("copy attempted a mutation of the source")
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		switch r.URL.Path {
		case copySourcePath:
			fmt.Fprintf(w, `{"environment":{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"source","registration":"confirmed","createdAt":%q},"specState":"restricted"}`,
				copySourceEnv, adminProjectAccount, adminProjectFixtureID, copySourceApp, firstApplyTestTime)
		case copySourcePath + "/specRevisions/5":
			f.count["sourceRevision"]++
			switch sourceMode {
			case "denied":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"code":7,"message":"private-server-error","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`)
			case "changed":
				fmt.Fprint(w, copyFixtureSnapshot(5, changedHistory))
			case "migration":
				fmt.Fprint(w, copyFixtureSnapshot(5, migration))
			default:
				fmt.Fprint(w, copyFixtureSnapshot(5, history))
			}
		default:
			t.Error("copy read a different source revision")
			w.WriteHeader(http.StatusNotFound)
		}
		return true
	})
	setSource := func(mode string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		sourceMode = mode
	}
	count := func(stage string) int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.count[stage]
	}
	root := protectedFixtureDir(t)
	copyMigrationConnections(t, filepath.Join(root, "migration.json"), copyTargetDatabaseEnv, copyTargetDatabase, copyTargetRegistration, "independent-run")
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	assertOutput := func(stdout, stderr string) {
		t.Helper()
		if (stdout == "" && out.Len() != 0) || !strings.Contains(out.String(), stdout) || !strings.Contains(diag.String(), stderr) {
			t.Fatalf("wanted %q / %q and received %q / %q", stdout, stderr, &out, &diag)
		}
		for _, private := range []string{firstApplyTestArg, firstApplyTestCAS, "private-server-error", f.primary, f.registration,
			copySourceDatabaseEnv, copyTargetDatabaseEnv, copySourceDatabase, copyTargetDatabase, copySourceRegistration, copyTargetRegistration, copyPrivateArg} {
			if private != "" && (strings.Contains(out.String(), private) || strings.Contains(diag.String(), private)) {
				t.Fatal("the copy exposed private input")
			}
		}
		out.Reset()
		diag.Reset()
	}
	const namedCopy = "copy env/source --revision 5 --to app/api --name " + firstApplyTestName
	const choices = " --reuse-image --copy-command"
	var confirmed string
	script := firstApplyScript{steps: []func() string{
		func() string {
			signIn()
			return "context use --project project/" + adminProjectFixtureID + "\n"
		},
		func() string {
			assertOutput(adminProjectFixtureID, "")
			return namedCopy + " --plan\n"
		},
		func() string {
			assertOutput("", errNamedApp.Error())
			return "context use --app app/origin-app -o name\n"
		},
		func() string {
			assertOutput("app/"+copySourceApp, "")
			return "copy env/" + copySourceEnv + " --revision 5 --into env/source --out-file copy.json\n"
		},
		func() string {
			assertOutput("", errCopySameEnvironment.Error())
			if count("sourceRevision") != 0 {
				t.Fatal("a copy between aliases of the same environment read the source declaration")
			}
			return "copy app/api --from-env env/source --revision 5 --to project/" + adminProjectFixtureID + " --name isolated-app --reserve-only\n"
		},
		func() string {
			assertOutput("", errNamedMissing.Error())
			if count("otherAppLookup") != 1 || count("sourceRevision") != 0 {
				t.Fatal("copy app searched the current application instead of the specified parent")
			}
			setSource("migration")
			return firstCopyTestCommand + choices + " --connections migration.json --plan\n"
		},
		func() string {
			assertOutput("", "explicit databaseMigration in --connections")
			return firstCopyTestCommand + choices + " --connections migration.json --confirm-grant " + strings.Repeat("a", 64) + "\n"
		},
		func() string {
			assertOutput("", "obtain a new database migration approval")
			if count("reserve") != 0 || count("grant") != 0 || count("assign") != 0 || count("replace") != 0 {
				t.Fatal("first copy attempted a mutation for a migration Job")
			}
			setSource("")
			return namedCopy + " --plan\n"
		},
		func() string {
			assertOutput("", "--copy-command")
			return namedCopy + choices + " --plan\n"
		},
		func() string {
			prefix := firstCopyTestCommand + choices + " --confirm-grant "
			_, token, ok := strings.Cut(out.String(), prefix)
			if !ok || !strings.Contains(out.String(), history.Digest) || !strings.Contains(out.String(), firstApplyTestDigest) ||
				count("reserve") != 0 || count("grant") != 0 {
				t.Fatal("the copy plan failed to identify the exact revision and image without mutations")
			}
			confirmed = prefix + strings.TrimSpace(token) + "\n"
			assertOutput("Copy env/"+copySourceEnv+" revision 5", "")
			setSource("changed")
			return confirmed
		},
		func() string {
			assertOutput("", "confirmation differs from the current source")
			setSource("denied")
			return confirmed
		},
		func() string {
			assertOutput("", "Check the source with get revisions --env env/"+copySourceEnv)
			if count("reserve") != 0 || count("grant") != 0 {
				t.Fatal("changed or inaccessible source triggered a destination mutation")
			}
			setSource("")
			return confirmed
		},
		func() string {
			assertOutput("", "reserving the environment")
			return confirmed
		},
		func() string {
			assertOutput("", "requesting the first controller assignment")
			return confirmed
		},
		func() string {
			assertOutput("", "saving revision 1")
			state, err := ioriStateDir()
			if err != nil {
				t.Fatal(err)
			}
			paths, err := filepath.Glob(filepath.Join(state, "apply-*-revision.json"))
			if err != nil || len(paths) != 1 {
				t.Fatal("the copy did not save one protected revision intent")
			}
			raw, err := os.ReadFile(paths[0])
			var journal cliintent.Record
			if err != nil || json.Unmarshal(raw, &journal) != nil || bytes.Contains(raw, []byte(firstApplyTestArg)) ||
				journal.Target.EnvironmentID != reservationEnv || journal.Source.Copy == nil ||
				journal.Source.Copy.Address.EnvironmentID != copySourceEnv || journal.Source.Copy.Digest != history.Digest {
				t.Fatal("the saved copy did not pin the source without storing its private declaration")
			}
			setSource("changed")
			var resumed, resumeErr bytes.Buffer
			if code := run(t.Context(), []string{"resume", "--intent-file", paths[0]}, &resumed, &resumeErr); code != 6 ||
				!strings.Contains(resumeErr.String(), "revision digest differs from the saved copy") || resumed.Len() != 0 ||
				count("replace") != 1 {
				t.Fatal("resuming the copy journal bypassed its pinned source revision")
			}
			setSource("")
			return confirmed
		},
		func() string {
			assertOutput("Revision 1 saved for env/"+reservationEnv, "waiting for revision readiness")
			return confirmed
		},
		func() string {
			assertOutput("ready", "")
			return "exit\n"
		},
	}}
	if code := adminSession(ctx, root, profile, &script, &out, &diag); code != 0 {
		t.Fatalf("admin copy ended with exit %d", code)
	}
	for stage, want := range map[string]int{"sourceLookup": 3, "sourceRevision": 12, "reserve": 2, "grant": 2, "register": 1, "assign": 2, "replace": 2, "status": 2} {
		if got := count(stage); got != want {
			t.Errorf("%s made %d requests, want %d", stage, got, want)
		}
	}
}
