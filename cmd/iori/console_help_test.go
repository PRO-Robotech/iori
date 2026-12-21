// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestConsoleTopicsAvailableBeforeLogin(t *testing.T) {
	for line, want := range map[string]string{
		"project grant --help":  "project grant --project",
		"help project grant":    "project grant --project",
		"admin workload --help": "workload grant",
		"workload grant -h":     "workload grant",
		"help workload revoke":  "workload revoke",
		"help admin web check":  "--expect-marker PUBLIC_LABEL",
		"web check --help":      "--expect-marker PUBLIC_LABEL",
	} {
		t.Run(line, func(t *testing.T) {
			var out, diag bytes.Buffer
			if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 0 || diag.Len() != 0 ||
				!strings.Contains(out.String(), "iori admin attach --port PORT console") || !strings.Contains(out.String(), want) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), diag.String())
			}
		})
	}
}

func TestAdminWebConsoleMarkerArguments(t *testing.T) {
	const env = "ien-0123456789abcdefg"
	const noteRef = "ABCDEFGHIJKLMNO234567PQRST@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	for _, tc := range []struct {
		line, label, tokenFile, reference string
	}{
		{`web check --env ` + env + ` --expect-marker simple --component app`, "simple", "", ""},
		{`iori web check --expect-marker "canary blue" --env ` + env + ` --component app --notes-token-file notes-token`, "canary blue", "notes-token", ""},
		{`web check --env ` + env + ` --expect-marker "stage \"blue\" \\ $(example) $HOME" --component app --note-ref ` + noteRef, `stage "blue" \ $(example) $HOME`, "", noteRef},
	} {
		words := strings.Fields(tc.line)
		if words[0] == "iori" {
			words = words[1:]
		}
		args, ok := adminWebConsoleArgs(tc.line, words[1:])
		options, parsed := parseAdminWeb(args)
		if !ok || !parsed || options.expectMarker != tc.label || options.envID != env || options.componentID != "app" ||
			options.notesTokenFile != tc.tokenFile || options.noteRef != tc.reference {
			t.Fatal("the console could not parse a label and the accompanying arguments")
		}
	}
	for _, line := range []string{
		`web check --expect-marker "private-value`,
		`web check --expect-marker "private-value"--env ` + env,
		"web check --expect-marker \"private-value\xff\"",
	} {
		if _, ok := adminWebConsoleArgs(line, strings.Fields(line)[1:]); ok {
			t.Fatal("the console accepted an invalid quoted label")
		}
	}
	line := `web check --component "app" --expect-marker private-value`
	args, ok := adminWebConsoleArgs(line, strings.Fields(line)[1:])
	if _, parsed := parseAdminWeb(append(args, "--env", env)); !ok || parsed {
		t.Fatal("the console interpreted quotes in an unrelated argument")
	}
}

func TestConsoleHelpNeverRunsLocalGrantsOrPrintsArguments(t *testing.T) {
	for _, line := range []string{"workload grant --app private-value", "admin workload revoke --binding private-value", "project grant --confirm private-value", "help workload private-value", "admin workload private-value --help"} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 ||
			strings.Contains(diag.String(), "private-value") || strings.Contains(diag.String(), "vault-intent close") {
			t.Errorf("unexpected handling of %q: exit %d, stdout %q, stderr %q", line, code, out.String(), diag.String())
		}
	}
}

func TestConsoleCommandsExplainWhereToRunWithoutEchoingFlags(t *testing.T) {
	for line, want := range map[string]string{
		"project list":                     "iori get projects",
		"project grant --confirm hidden":   "iori admin attach --port PORT console",
		"web check --env hidden":           "iori admin attach --port PORT console",
		"workload grant --app hidden":      "iori admin attach --port PORT console",
		"workload revoke --binding hidden": "iori admin attach --port PORT console",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 ||
			!strings.Contains(diag.String(), want) || strings.Contains(diag.String(), "hidden") {
			t.Errorf("unexpected guidance for %q: exit %d, stdout %q, stderr %q", line, code, out.String(), diag.String())
		}
	}
}
