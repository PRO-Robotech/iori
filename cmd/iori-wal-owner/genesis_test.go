// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOwnerRejectsOneShotKubernetesWrites(t *testing.T) {
	for _, args := range [][]string{
		{"bootstrap-closed", "--help"},
		{"genesis", "--config", "/unused"},
		{"genesis", "--config", "/unused", "--authorize-clients"},
		{"database-clients", "--config", "/unused", "--open"},
		{"kaname-history", "--config", "/unused", "--wal-controller"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage:") {
			t.Fatalf("unexpected one-shot command accepted: %v, status %d", args, code)
		}
	}
}
