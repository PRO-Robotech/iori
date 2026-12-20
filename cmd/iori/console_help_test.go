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
		"help admin web check":  "web check --env",
		"web check --help":      "web check --env",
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
