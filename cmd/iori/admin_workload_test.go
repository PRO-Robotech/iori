// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminWorkloadOnlyAcceptsAnExactObjectAndKnownBinding(t *testing.T) {
	const (
		env     = "ien-00000000000000001"
		secret  = "ise-00000000000000001"
		config  = "icf-00000000000000001"
		binding = "acb00000000000000001"
	)
	for _, tc := range []struct {
		name   string
		args   string
		action bool
		kind   string
	}{
		{"grant one Secret", "grant --secret " + secret, false, "secret"},
		{"read known Config grant", "grant --config " + config + " --binding " + binding, false, "config"},
		{"revoke known Secret grant", "revoke --secret " + secret + " --binding " + binding, true, "secret"},
		{"revoke without binding", "revoke --secret " + secret, true, ""},
		{"noncanonical binding", "revoke --config " + config + " --binding acb001", true, ""},
		{"wrong ID type", "grant --secret " + config, false, ""},
		{"two targets", "grant --config " + config + " --secret " + secret, false, ""},
		{"duplicate flag", "grant --config " + config + " --config " + config, false, ""},
		{"explicit empty flag", "grant --config " + config + " --secret=", false, ""},
		{"caller supplies role", "grant --config " + config + " --role another", false, ""},
		{"caller supplies subject", "grant --secret " + secret + " --subject another", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(strings.Fields(tc.args), "--env", env, "--app-intent", "first.intent.json")
			options, err := parseAdminWorkload(args)
			if tc.kind == "" {
				if err == nil {
					t.Fatal("accepted unscoped workload arguments")
				}
				return
			}
			if err != nil || options.revoke != tc.action || options.itemKind != tc.kind || options.envID != env ||
				options.intentFile != "first.intent.json" {
				t.Fatalf("did not accept the exact workload arguments: %+v, %v", options, err)
			}
		})
	}
}

func TestAdminWorkloadRejectsFilesOutsideAttachedSession(t *testing.T) {
	workspace := t.TempDir()
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, workspace)
	for _, path := range []string{"../first.intent.json", "./first.intent.json", "subdir/first.intent.json",
		filepath.Join(filepath.Dir(workspace), "first.intent.json"), workspace + "/../first.intent.json", "iori"} {
		var stderr bytes.Buffer
		args := []string{"grant", "--app-intent", path, "--env", "ien-00000000000000001", "--secret", "ise-00000000000000001"}
		if got := runAdminWorkload(ctx, profile{}, args, io.Discard, &stderr); got != 2 ||
			!strings.Contains(stderr.String(), "current session only") {
			t.Fatalf("accepted an unsafe file path %q: %d, %s", path, got, &stderr)
		}
	}
	if _, err := parseCommand([]string{"workload", "grant", "--help"}); err == nil {
		t.Fatal("the public CLI accepted an attached-only command")
	}
}
