// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	getTestProject = "prj00000000000000001"
	getTestApp     = "iap-0123456789abcdefg"
	getTestEnv     = "ien-0123456789abcdefg"
)

func TestGetCommandReadsIDsWithoutChangingExistingJSONCommands(t *testing.T) {
	t.Setenv("IORI_PROFILE", "selected")
	for _, tc := range []struct{ args, name, id, parent, output string }{
		{"describe app/" + getTestApp, "app describe", getTestApp, "", "table"},
		{"describe app " + getTestApp + " -o json", "app describe", getTestApp, "", "json"},
		{"describe env " + getTestEnv, "env describe", getTestEnv, "", "table"},
		{"describe -o json env/" + getTestEnv, "env describe", getTestEnv, "", "json"},
		{"get accounts", "account list", "", "", "table"},
		{"get projects", "project list", "", "", "table"},
		{"get projects --account acc00000000000000009", "project list", "", "acc00000000000000009", "table"},
		{"get apps", "app list", "", "", "table"},
		{"get apps --project " + getTestProject, "app list", "", getTestProject, "table"},
		{"get -o wide applications --project " + getTestProject, "app list", "", getTestProject, "wide"},
		{"get application -o name " + getTestApp, "app get", getTestApp, "", "name"},
		{"get envs --app " + getTestApp + " --page-size 25", "env list", "", getTestApp, "table"},
		{"get env " + getTestEnv + " --output=json", "env get", getTestEnv, "", "json"},
		{"app list --project " + getTestProject, "app list", "", getTestProject, "json"},
		{"env list --app " + getTestApp + " -o json", "env list", "", getTestApp, "json"},
		{"status --env " + getTestEnv + " -o json", "status", "", "", "json"},
	} {
		cmd, err := parseCommand(strings.Fields(tc.args))
		if err != nil || cmd.name != tc.name || cmd.profile != "selected" || cmd.resourceID != tc.id || cmd.parentID != tc.parent || cmd.output != tc.output {
			t.Fatalf("%s: %v %v", tc.args, cmd, err)
		}
	}
}

func TestCatalogReferencesNavigateToEnvironmentDiagnostics(t *testing.T) {
	t.Setenv("IORI_PROFILE", "selected")
	var output bytes.Buffer
	const accountID = "acc00000000000000009"
	if err := writeAccountCatalog(&output, "name", []ioriclient.KanameAccount{{ID: accountID}}); err != nil {
		t.Fatal(err)
	}
	account := strings.TrimSuffix(output.String(), "\n")
	for _, tc := range []struct {
		resource, name string
	}{
		{"projects", "project list"},
		{"member/usr00000000000000001", "member get"},
	} {
		cmd, err := parseCommand([]string{"get", tc.resource, "--account", account})
		if err != nil || cmd.name != tc.name || cmd.parentID != accountID {
			t.Errorf("get %s for %q: command = %q, account = %q, error = %v", tc.resource, account, cmd.name, cmd.parentID, err)
		}
	}
	output.Reset()
	if err := writeProjectCatalog(&output, "name", []ioriclient.KanameProject{{ID: getTestProject}}); err != nil {
		t.Fatal(err)
	}
	project := strings.TrimSuffix(output.String(), "\n")
	for _, tc := range []struct {
		resource, name string
	}{
		{"grants", "grant list"},
		{"grant/" + getGrantTestBinding, "grant get"},
	} {
		cmd, err := parseCommand([]string{"get", tc.resource, "--project", project})
		if err != nil || cmd.name != tc.name || cmd.parentID != getTestProject {
			t.Errorf("get %s for %q: command = %q, project = %q, error = %v", tc.resource, project, cmd.name, cmd.parentID, err)
		}
	}
	appList, err := parseCommand([]string{"get", "apps", "--project", project, "-o", "name"})
	if err != nil || appList.name != "app list" || appList.parentID != getTestProject {
		t.Fatalf("apps for %q parsed as %+v, error = %v", project, appList, err)
	}
	output.Reset()
	apps := &ioriv1.ListApplicationsResponse{Applications: []*ioriv1.Application{{Id: getTestApp}}}
	if err := writeCatalogResult(&output, io.Discard, appList, apps); err != nil {
		t.Fatal(err)
	}
	app := strings.TrimSuffix(output.String(), "\n")
	envList, err := parseCommand([]string{"get", "envs", "--app", app, "-o", "name"})
	if err != nil || envList.name != "env list" || envList.parentID != getTestApp {
		t.Fatalf("envs for %q parsed as %+v, error = %v", app, envList, err)
	}
	output.Reset()
	envs := &ioriv1.ListEnvironmentsResponse{Environments: []*ioriv1.Environment{{Id: getTestEnv}}}
	if err := writeCatalogResult(&output, io.Discard, envList, envs); err != nil {
		t.Fatal(err)
	}
	env := strings.TrimSuffix(output.String(), "\n")
	for _, tc := range []struct {
		verb, name, output string
		catalogRead        bool
	}{
		{"get", "env get", "table", true},
		{"describe", "env describe", "table", true},
		{"logs", "logs", "text", false},
		{"top", "top", "table", false},
		{"status", "status", "json", false},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			cmd, err := parseCommand([]string{tc.verb, env})
			id := cmd.envID
			if tc.catalogRead {
				id = cmd.resourceID
			}
			if err != nil || cmd.name != tc.name || id != getTestEnv || cmd.profile != "selected" || cmd.output != tc.output {
				t.Fatalf("%s %q parsed as %+v, error = %v", tc.verb, env, cmd, err)
			}
		})
	}
	for _, tc := range []struct {
		resource, name string
	}{
		{"assignment", "assignment get"},
		{"revisions", "revision list"},
		{"revision/17", "revision get"},
		{"databases", "database list"},
		{"database/" + dbCatalogSource, "database get"},
		{"secrets", "secret list"},
		{"configs", "config list"},
	} {
		cmd, err := parseCommand([]string{"get", tc.resource, "--env=" + env})
		if err != nil || cmd.name != tc.name || cmd.envID != getTestEnv {
			t.Errorf("get %s for %q: command = %q, environment = %q, error = %v", tc.resource, env, cmd.name, cmd.envID, err)
		}
	}
}

func TestGetRejectsUnsupportedScopeAndNeverEchoesInput(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	for _, args := range []string{"get apps --project=", "get envs", "get envs --project " + getTestProject, "get env foo-private",
		"get projects --page-size 1", "get app " + getTestApp + " --project " + getTestProject,
		"get app " + getTestApp + " --page-token private-cursor", "get app " + getTestApp + " extra",
		"get projects -o yaml", "get rolebindings", "get projects --unsupported=private", "get apps --project invalid", "get apps -o --help",
		"describe app/" + getTestApp + " --env " + getTestEnv, "describe app/private", "describe env " + getTestEnv + " -o name", "describe envs --app " + getTestApp,
		"describe env private", "describe env " + getTestEnv + " --profile ../private",
		"get accounts --account=acc00000000000000009", "get project/", "get accounts --project " + getTestProject,
		"get account private", "get project " + getTestProject + " --account acc00000000000000009",
		"get projects --account=", "get accounts --page-token private", "get envs --app " + getTestApp + " --account acc00000000000000009",
		"get databases", "get db --app " + getTestApp, "get databases --env " + getTestEnv + " --page-size 0",
		"get secrets --app " + getTestApp, "get configs --env " + getTestEnv + " --include-values",
		"get secret " + vaultReadTestConfig, "get config " + vaultReadTestConfig + " --env " + getTestEnv,
		"get secrets --env " + getTestEnv + " --project " + getTestProject, "get projects --env=",
		"get env/" + getTestEnv + " " + getTestEnv, "get env/", "get app/" + getTestApp + "/suffix",
		"auth status --profile ../private", "auth status -o wide", "auth status --vault",
		"get projects --profile ../private", "get env " + getTestApp, "get envs --app " + getTestApp + " --page-size 101",
		"get apps --project app/" + getTestProject, "get apps --project project/" + getTestProject + "/private",
		"get envs --app env/" + getTestApp, "get envs --app app/" + getTestApp + "/private",
		"get projects --account project/acc00000000000000009", "get projects --account account/acc00000000000000009/private",
		"get grants --project app/" + getTestProject, "get grants --project project/" + getTestProject + "/private",
		"get assignment --env app/" + getTestEnv, "get databases --env env/" + getTestEnv + "/private"} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(args), &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Fatalf("invalid get %q returned %d, %q, %q", args, code, &out, &diag)
		}
	}
	var diag bytes.Buffer
	if code := runAttachedAdminCommand(t.Context(), []string{"get", "projects", "--profile", "foreign"}, io.Discard, &diag); code != 2 || !strings.Contains(diag.String(), "installed Iori profile") {
		t.Fatalf("attached query crossed profiles: code %d, %q", code, &diag)
	}
}

func TestGetOutputDoesNotExposeSpecPreconditionOrCursorInTable(t *testing.T) {
	env := &ioriv1.Environment{Id: getTestEnv, ApplicationId: getTestApp, ProjectId: getTestProject, AccountId: "acc00000000000000001", Name: "prod", Registration: "confirmed",
		CreatedAt: timestamppb.New(time.Unix(1700000000, 0))}
	view := &ioriv1.EnvironmentView{Environment: env, WritePrecondition: proto.String("sensitive-cas"),
		SpecState: proto.String("present"), Current: &ioriv1.SpecSnapshot{Revision: 12, Spec: &ioriv1.ApplicationSpec{
			Components: []*ioriv1.ComponentSpec{{ComponentId: "sensitive-component"}}}}}
	for _, format := range []string{"table", "wide", "json", "name"} {
		var out, hints bytes.Buffer
		if err := writeCatalogResult(&out, &hints, command{name: "env get", output: format}, view); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), getTestEnv) || strings.Contains(out.String(), "sensitive") || hints.Len() != 0 {
			t.Fatalf("unexpected %s output", format)
		}
		switch format {
		case "wide":
			if !strings.Contains(out.String(), getTestProject) || !strings.Contains(out.String(), getTestApp) {
				t.Fatal("missing parent IDs")
			}
		case "name":
			if out.String() != "env/"+getTestEnv+"\n" {
				t.Fatal("expected resource identifier only")
			}
		case "table":
			if !strings.Contains(out.String(), "REVISION") || !strings.Contains(out.String(), "12") || strings.Contains(out.String(), "READY") {
				t.Fatal("misrepresented desired status")
			}
		case "json":
			var obj map[string]json.RawMessage
			if json.Unmarshal(out.Bytes(), &obj) != nil || len(obj) != 3 || string(obj["revision"]) != `"12"` || string(obj["specState"]) != `"present"` {
				t.Fatal("invalid metadata output")
			}
		}
	}
	list := &ioriv1.ListEnvironmentsResponse{NextPageToken: proto.String("sensitive-page-token"), Environments: []*ioriv1.Environment{env}}
	var out, hints bytes.Buffer
	if err := writeCatalogResult(&out, &hints, command{name: "env list", output: "table"}, list); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String()+hints.String(), "sensitive") || !strings.Contains(hints.String(), "--page-token") {
		t.Fatal("missing safe page hint")
	}
}

func TestGetProjectsTableIsTerminalSafe(t *testing.T) {
	var out bytes.Buffer
	input := []ioriclient.KanameProject{{Name: "foo\n\x1b[2Jbar\u202e", ID: getTestProject, AccountName: "Екатерина\t👤"}}
	if err := writeProjectCatalog(&out, "table", input); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 2 || strings.ContainsAny(out.String(), "\x1b\u202e\t") || !strings.Contains(out.String(), getTestProject) {
		t.Fatal("a project rewrote another row or column")
	}
	out.Reset()
	if err := writeProjectCatalog(&out, "json", nil); err != nil || strings.TrimSpace(out.String()) != `{"projects":[]}` {
		t.Fatal("empty JSON list lost its shape")
	}
}

func TestGetAndSubcommandHelpNeedsNoSession(t *testing.T) {
	for _, tc := range []struct{ args, want, exclude string }{
		{"help get", "get projects", "secret delete"},
		{"get apps --help", "--project PROJECT_ID", "secret delete"},
		{"deploy --help", "--intent-file", "profile set"},
		{"help auth login", "--registration", "spec history"},
		{"auth status --help", "locally", "secret create"},
		{"describe env --help", "exact status", "deploy --env"},
		{"describe database --help", "describe database/SOURCE_ID", "describe env"},
		{"wait --help", "--for=condition=Ready", "describe env"},
		{"status --help", "--watch", "admin --help"},
		{"app --help", "app create", "secret list"},
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(tc.args), &out, &diag); code != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), tc.exclude) || diag.Len() != 0 {
			t.Fatalf("%s: %d %s %s", tc.args, code, &out, &diag)
		}
	}
	var attached bytes.Buffer
	if code := runAttachedAdminCommand(t.Context(), []string{"get", "--help"}, &attached, io.Discard); code != 0 || strings.Contains(attached.String(), "iori get") || !strings.Contains(attached.String(), "get projects") {
		t.Fatal("wrong attached syntax")
	}
}

func TestCLIExplainsPreservingAcceptedDatabaseOrders(t *testing.T) {
	for _, field := range []string{"/databaseRequests", "/spec/databaseRequests"} {
		failure := &ioriclient.APIError{HTTPStatus: 400, Reason: "DATABASE_REQUESTS_IMMUTABLE", FieldViolations: []ioriclient.FieldViolation{{Reason: "CONFLICT", Field: field}}}
		var diagnostic bytes.Buffer
		writeRequestError(&diagnostic, ioriclient.ResponseMeta{RequestID: "request-1"}, failure)
		if !strings.Contains(diagnostic.String(), field) || !strings.Contains(diagnostic.String(), "request IDs and classes") ||
			!strings.Contains(diagnostic.String(), "request-1") || errors.Is(failure, ioriclient.ErrAmbiguous) || ioriclient.ExitCode(failure) != 1 {
			t.Fatalf("unexpected diagnostic %q", diagnostic.String())
		}
	}
}
