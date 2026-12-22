// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/testfs"
)

func TestAuthorityOwnerModesRequireTheirOwnConfiguration(t *testing.T) {
	dir := testfs.PrivateDir(t)
	walConfig := filepath.Join(dir, "wal-owner.json")
	historyConfig := filepath.Join(dir, "config.json")
	if err := os.WriteFile(walConfig, []byte(`{"postgres":{"peers":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(historyConfig, []byte(`{"signingKeyFile":"/unused"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	missingConfig := filepath.Join(dir, "missing.json")
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"--help"}, 0, usage},
		{"controller help", []string{"kind-controller", "--help"}, 0, "kind-controller [--wal-clients]"},
		{"controller fixed configuration", []string{"kind-controller", "--config", walConfig}, 2, "kind-controller [--wal-clients]"},
		{"controller rejects duplicate flag", []string{"kind-controller", "--wal-clients", "--wal-clients"}, 2, "kind-controller [--wal-clients]"},
		{"controller rejects mixed modes", []string{"kind-controller", "postgres-wal"}, 2, "kind-controller [--wal-clients]"},
		{"owner rejects controller", []string{"postgres-wal", "--config", walConfig, "--wal-controller"}, 2, "postgres-wal --config PATH"},
		{"default rejects controller", []string{"--config", walConfig, "--wal-controller"}, 2, "postgres-wal --config PATH"},
		{"owner rejects client ingress", []string{"postgres-wal", "--config", walConfig, "--wal-clients"}, 2, "postgres-wal --config PATH"},
		{"WAL help", []string{"postgres-wal", "--help"}, 0, "postgres-wal --config PATH"},
		{"history help", []string{"kaname-history", "--help"}, 0, "kaname-history --config PATH"},
		{"WAL mode", []string{"postgres-wal", "--config", missingConfig}, 1, "could not read trusted WAL owner configuration"},
		{"legacy WAL invocation", []string{"--config", missingConfig}, 1, "could not read trusted WAL owner configuration"},
		{"history mode", []string{"kaname-history", "--config", missingConfig}, 1, "could not read trusted Kaname registration history owner configuration"},
		{"WAL mode with history schema", []string{"postgres-wal", "--config", historyConfig}, 1, "WAL owner configuration has an unknown JSON property"},
		{"history mode with WAL schema", []string{"kaname-history", "--config", walConfig}, 1, "Kaname registration history owner configuration has an unknown JSON property"},
		{"history mode without config", []string{"kaname-history"}, 2, "kaname-history --config PATH"},
		{"unknown mode", []string{"history", "--config", missingConfig}, 2, usage},
		{"multiple modes", []string{"postgres-wal", "--config", missingConfig, "kaname-history"}, 2, "postgres-wal --config PATH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, &stdout, &stderr)
			result, extra := stderr.String(), stdout.String()
			if tc.code == 0 {
				result, extra = extra, result
			}
			if code != tc.code || !strings.Contains(result, tc.want) || extra != "" {
				t.Fatalf("run returned %d, stdout %q, stderr %q, want %d and %q", code, &stdout, &stderr, tc.code, tc.want)
			}
		})
	}
}
