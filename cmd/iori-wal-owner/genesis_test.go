// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenesisCLIValidatesArgumentsAndHidesConfiguration(t *testing.T) {
	secret := "secret-value-that-must-stay-in-the-file"
	bad := writeGenesisFixture(t, []byte(`{"unknown":"`+secret+`"}`))
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"genesis", "--help"}, 0},
		{[]string{"genesis"}, 2},
		{[]string{"genesis", "--config", bad, "extra"}, 2},
		{[]string{"genesis", "--config", bad}, 1},
	} {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), tc.args, &stdout, &stderr)
		if code != tc.code || strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Fatalf("run status %d, want %d, or output included configuration", code, tc.code)
		}
		switch code {
		case 0:
			if strings.TrimSpace(stdout.String()) != genesisUsage || stderr.Len() != 0 {
				t.Fatal("genesis help must use only stdout")
			}
		case 1:
			if stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != "WAL genesis configuration is invalid" {
				t.Fatal("invalid genesis configuration must return a redacted diagnostic")
			}
		case 2:
			if stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != genesisUsage {
				t.Fatal("invalid genesis arguments must return usage on stderr")
			}
		}
	}
}

func writeGenesisFixture(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wal-genesis.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
