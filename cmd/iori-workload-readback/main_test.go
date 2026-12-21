// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkloadReadbackCLI(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	nativeOpenError := "could not read trusted native workload sampler configuration"
	if runtime.GOOS != "linux" {
		nativeOpenError = "native workload sampling requires Linux"
	}
	for _, tc := range []struct {
		name string
		args []string
		exit int
		want string
	}{
		{"native mTLS server", []string{"--native-sampler-config", missing, "--native-sampler-serve"}, 1, nativeOpenError},
		{"readback server", []string{"--config", missing}, 1, "could not read trusted workload readback configuration"},
		{"routed workload sampler", []string{"--sampler-config", missing}, 1, "could not read trusted workload sampler configuration"},
		{"retired single observation", []string{"--native-sampler-config", missing}, 2, "must be used together"},
		{"retired stdin window", []string{"--native-sampler-config", missing, "--native-sampler-window"}, 2, "flag provided but not defined"},
		{"serve with a different config", []string{"--config", missing, "--native-sampler-serve"}, 2, "must be used together"},
		{"multiple configuration modes", []string{"--sampler-config", missing, "--native-sampler-config", missing, "--native-sampler-serve"}, 2, "requires exactly one"},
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
