// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkloadReadbackCLI(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, tc := range []struct {
		name string
		args []string
		exit int
		want string
	}{
		{"readback server", []string{"--config", missing}, 1, "could not read trusted workload readback configuration"},
		{"observation API", []string{"--observation-api-config", missing}, 1, "could not read trusted route observation API configuration"},
		{"removed native listener", []string{"--native-sampler-config", missing, "--native-sampler-serve"}, 2, "flag provided but not defined"},
		{"removed direct Kubernetes reader", []string{"--sampler-config", missing}, 2, "flag provided but not defined"},
		{"retired single observation", []string{"--native-sampler-config", missing}, 2, "flag provided but not defined"},
		{"retired stdin window", []string{"--native-sampler-window"}, 2, "flag provided but not defined"},
		{"retired serve flag", []string{"--config", missing, "--native-sampler-serve"}, 2, "flag provided but not defined"},
		{"multiple configuration modes", []string{"--config", missing, "--observation-api-config", missing}, 2, "requires exactly one"},
		{"no configuration", nil, 2, "requires exactly one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			status := dispatch(t.Context(), tc.args, &stderr)
			if status != tc.exit || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("exit status %d with %q, want %d and %q", status, stderr.String(), tc.exit, tc.want)
			}
		})
	}
}
