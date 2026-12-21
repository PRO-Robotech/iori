// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunAcceptsSeparatedServeAndMigrationFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		text string
	}{
		{"serve help", []string{"serve", "--help"}, 0, "serve --config"},
		{"migrate help", []string{"migrate", "--help"}, 0, "migrate --dsn-file"},
		{"API flags in migrate mode", []string{"migrate", "--config", "/api"}, 2, "migrate --dsn-file"},
		{"migration flags in serve mode", []string{"serve", "--dsn-file", "/dsn"}, 2, "serve --config"},
		{"requires migration credentials", []string{"migrate"}, 1, "a DSN file and a positive timeout are required"},
		{"migration always terminates", []string{"migrate", "--sidecar"}, 2, "migrate --dsn-file"},
		{"migration cannot open the client policy", []string{"migrate", "--authorize-clients"}, 2, "migrate --dsn-file"},
		{"migration cannot inspect WAL or policy", []string{"migrate", "--require-wal", "--dsn-file", "/nonexistent"}, 2, "migrate --dsn-file"},
		{"migration consumes only SQL inputs", []string{"migrate", "--dsn-file", "/nonexistent"}, 1, "cannot read the migration DSN file"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(test.args, &stdout, &stderr)
			if code != test.code || !strings.Contains(stdout.String()+stderr.String(), test.text) {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if code == 0 && stderr.Len() != 0 || code != 0 && stdout.Len() != 0 {
				t.Fatalf("unexpected output stream stdout=%q stderr=%q", stdout.String(), stderr.String())
			}
		})
	}
}
