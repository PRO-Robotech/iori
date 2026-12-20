// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cnpglogs

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"testing"
)

func TestVectorAndReaderUseTheSameClosedPostgreSQLDiagnostics(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/platform/observability/templates/managed-vector-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := regexp.MustCompile(`!includes\((\[[^\n]+\]), state\)`)
	var configured []string
	matches := p.FindSubmatch(raw)
	if len(matches) != 2 || json.Unmarshal(matches[1], &configured) != nil || !slices.Equal(configured, SQLStates()) {
		t.Fatal("Vector SQLSTATE selector and reader diagnostic allowlist differ")
	}
	for _, state := range configured {
		if detail, ok := Diagnostic(Severity, state); !ok || detail == "" {
			t.Fatalf("missing description for %s", state)
		}
	}
	for _, state := range []string{"00000", "28P01", "P0001", "23505\n", "42p01"} {
		if detail, ok := Diagnostic(Severity, state); ok || detail != "" {
			t.Fatalf("accepted unlisted SQLSTATE %q", state)
		}
	}
	if detail, ok := Diagnostic("FATAL", "23505"); ok || detail != "" {
		t.Fatal("accepted a non-ERROR event")
	}
}
