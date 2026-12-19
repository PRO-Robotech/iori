// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestVersionRequiresNoProfileOrLogin(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "deliberately-relative")
	t.Setenv("IORI_TOKEN_FILE", "must-never-be-read")
	for _, args := range [][]string{{"version"}, {"--version"}, {"version", "--client", "-o", "table"}} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), args, &out, &diag); code != 0 || diag.Len() != 0 ||
			!strings.Contains(out.String(), "Iori client: "+clientRevision+" (") || !strings.Contains(out.String(), runtime.GOOS+"/"+runtime.GOARCH) {
			t.Fatalf("%v: code %d output %q error %q", args, code, &out, &diag)
		}
	}
	for _, args := range [][]string{{"version", "-o", "json"}, {"version", "--client", "--output=json"}} {
		var out, diag bytes.Buffer
		var result map[string]clientVersion
		if code := run(t.Context(), args, &out, &diag); code != 0 || diag.Len() != 0 ||
			json.Unmarshal(out.Bytes(), &result) != nil || len(result) != 1 ||
			result["clientVersion"] != (clientVersion{clientRevision, runtime.GOOS + "/" + runtime.GOARCH, runtime.Version()}) {
			t.Fatalf("%v: code %d output %q error %q", args, code, &out, &diag)
		}
	}
	for _, args := range [][]string{{"version", "--help"}, {"help", "version"}} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), args, &out, &diag); code != 0 || diag.Len() != 0 ||
			!strings.Contains(out.String(), "iori version") || !strings.Contains(out.String(), "release.json") {
			t.Fatalf("%v: code %d output %q error %q", args, code, &out, &diag)
		}
	}
}

func TestVersionInvalidArgumentsArePrivate(t *testing.T) {
	for _, args := range [][]string{{"version", "--client=false"}, {"version", "--private-parameter=private-value"}, {"version", "private-value"}, {"version", "-o", "private-value"}} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), args, &out, &diag); code != 2 || out.Len() != 0 ||
			strings.Contains(diag.String(), "private") || !strings.Contains(diag.String(), "version ") {
			t.Fatalf("code %d output %q error %q", code, &out, &diag)
		}
	}
}

func TestAuthStatusExplainsMissingProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"auth", "status", "--profile", "first-use", "-o", "json"}, &out, &diag); code != 2 ||
		out.Len() != 0 || !strings.Contains(diag.String(), "first-use") || strings.Contains(diag.String(), dir) ||
		!strings.Contains(diag.String(), "iori admin attach --help") || !strings.Contains(diag.String(), "iori profile set --help") {
		t.Fatalf("code %d output %q error %q", code, &out, &diag)
	}
}
