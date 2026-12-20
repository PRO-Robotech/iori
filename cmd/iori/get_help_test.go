// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestGetResourceHelp(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	for _, tc := range []struct {
		resources []string
		forms     string
		paging    bool
	}{
		{[]string{"account", "accounts"}, "accounts\naccount ACCOUNT_ID\naccount/ACCOUNT_ID", false},
		{[]string{"member", "member/usr00000000000000001"}, "member USER_ID --account ACCOUNT_ID\nmember/USER_ID --account ACCOUNT_ID", false},
		{[]string{"project", "projects"}, "projects [--account ACCOUNT_ID]\nproject PROJECT_ID\nproject/PROJECT_ID", false},
		{[]string{"grant", "grants"}, "grants --project PROJECT_ID\ngrant BINDING_ID --project PROJECT_ID\ngrant/BINDING_ID --project PROJECT_ID", false},
		{[]string{"app", "apps", "application", "applications"}, "apps\napps --project PROJECT_ID\napp APP_ID\napp/APP_ID", true},
		{[]string{"env", "envs", "environment", "environments"}, "envs --app APP_ID\nenv ENV_ID\nenv/ENV_ID", true},
		{[]string{"assignment", "assignment/" + getTestEnv}, "assignment --env ENV_ID\nassignment/ENV_ID", false},
		{[]string{"revision", "revisions", "revision/17"}, "revisions --env ENV_ID\nrevision N --env ENV_ID\nrevision/N --env ENV_ID", false},
		{[]string{"database", "databases", "db", "database/" + dbCatalogSource}, "databases --env ENV_ID\ndatabase SOURCE_ID --env ENV_ID\ndatabase/SOURCE_ID --env ENV_ID", false},
		{[]string{"secret", "secrets"}, "secrets --env ENV_ID\nsecret SECRET_ID\nsecret/SECRET_ID", true},
		{[]string{"config", "configs"}, "configs --env ENV_ID\nconfig CONFIG_ID\nconfig/CONFIG_ID", true},
	} {
		want := "  iori get " + strings.ReplaceAll(tc.forms, "\n", "\n  iori get ")
		for _, resource := range tc.resources {
			t.Run(resource, func(t *testing.T) {
				for _, line := range []string{"get " + resource + " --help", "get -o wide " + resource + " -h", "help get " + resource} {
					var out, diag bytes.Buffer
					code := run(t.Context(), strings.Fields(line), &out, &diag)
					_, body, hasUsage := strings.Cut(out.String(), "\nUsage:\n")
					forms, body, hasExamples := strings.Cut(body, "\n\nExamples:\n")
					examples, _, _ := strings.Cut(body, "\n\n")
					if code != 0 || diag.Len() > 0 || !hasUsage || !hasExamples || forms != want ||
						!strings.Contains(out.String(), getOutputHelp) || !strings.Contains(out.String(), "--profile NAME") ||
						strings.Contains(out.String(), "--page-token") != tc.paging {
						t.Fatalf("%q exited %d, stdout %q, stderr %q", line, code, &out, &diag)
					}
					checkGetHelpExamples(t, examples)
				}
			})
		}
	}
}

func checkGetHelpExamples(t *testing.T, examples string) {
	t.Helper()
	lines := strings.Split(examples, "\n")
	if len(lines) > 2 {
		t.Fatalf("expected one or two examples, got %q", examples)
	}
	values := strings.NewReplacer(
		"ACCOUNT_ID", "acc00000000000000001", "PROJECT_ID", getTestProject,
		"USER_ID", "usr00000000000000001",
		"APP_ID", getTestApp, "ENV_ID", getTestEnv, "BINDING_ID", getGrantTestBinding,
		"SECRET_ID", vaultReadTestSecret, "CONFIG_ID", vaultReadTestConfig, "SOURCE_ID", dbCatalogSource,
	)
	for _, example := range lines {
		line, ok := strings.CutPrefix(example, "  iori get ")
		if !ok {
			t.Fatalf("invalid example %q", example)
		}
		if cmd, err := parseCommand(strings.Fields("get " + values.Replace(line))); err != nil || cmd.name == "" {
			t.Fatalf("unsupported example %q: %v", example, err)
		}
	}
}

func TestGetHelpCatalogAndUnknownTopics(t *testing.T) {
	for _, line := range []string{"get --help", "get -h", "help get"} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 0 || diag.Len() != 0 {
			t.Fatalf("%q exited %d, stderr %q", line, code, &diag)
		}
		for _, form := range []string{"accounts", "member USER_ID --account ACCOUNT_ID", "member/USER_ID --account ACCOUNT_ID", "grants --project PROJECT_ID", "assignment/ENV_ID", "revision/N --env ENV_ID", "database SOURCE_ID --env ENV_ID", "database/SOURCE_ID --env ENV_ID", "config CONFIG_ID"} {
			if !strings.Contains(out.String(), "\n  iori get "+form+"\n") {
				t.Errorf("%q did not contain %q", line, form)
			}
		}
	}
	for _, line := range []string{"get unsupported-private --help", "help get unsupported-private"} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 ||
			!strings.Contains(diag.String(), "iori get --help") || strings.Contains(diag.String(), "private") {
			t.Errorf("unknown topic exited %d, stdout %q, stderr %q", code, &out, &diag)
		}
	}
}

func TestEnvironmentHelpLinksLogsAndMetrics(t *testing.T) {
	for _, mode := range []helpMode{localHelp, consoleHelp, attachedConsoleHelp} {
		inside := mode != localHelp
		prefix := "iori "
		if inside {
			prefix = ""
		}
		for _, tc := range []struct {
			line string
			want []string
		}{
			{"get apps --help", []string{prefix + "get apps --project project/PROJECT_ID -o name", prefix + "get envs --app app/APP_ID"}},
			{"get env --help", []string{prefix + "get envs --app app/APP_ID -o name", prefix + "describe env/ENV_ID", prefix + "status env/ENV_ID --revision N", prefix + "logs env/ENV_ID.", "iori.observer", prefix + "logs env/ENV_ID --source ingress", prefix + "top env/ENV_ID"}},
			{"describe env --help", []string{prefix + "get envs --app APP_ID -o name", prefix + "status env/ENV_ID --revision N", prefix + "logs env/ENV_ID.", "iori.observer", prefix + "logs env/ENV_ID --source ingress", prefix + "top env/ENV_ID"}},
			{"logs env/ENV_ID --help", []string{prefix + "get envs --app APP_ID -o name", prefix + "logs env/ID"}},
			{"top --help", []string{prefix + "get envs --app APP_ID -o name", "HTTP requests and 5xx responses"}},
			{"status env/ENV_ID --help", []string{prefix + "get envs --app APP_ID -o name", prefix + "status env/ENV_ID", prefix + "status --env ENV_ID", "describe env/ENV_ID"}},
		} {
			var out, diag bytes.Buffer
			code := runStandardCommand(t.Context(), strings.Fields(tc.line), mode, &out, &diag)
			if code != 0 || diag.Len() != 0 || inside && strings.Contains(out.String(), "iori ") {
				t.Fatalf("%q with inside=%t exited %d, stdout %q, stderr %q", tc.line, inside, code, &out, &diag)
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("%q with inside=%t did not include %q", tc.line, inside, want)
				}
			}
		}
	}
}
