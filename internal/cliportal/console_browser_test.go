//go:build unix && browser

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os/exec"
	"testing"
	"time"
)

// TestConsoleChromium exercises the actual embedded assets through the TLS
// gateway. Scope Chromium's temporary trust exception to the httptest key.
func TestConsoleChromium(t *testing.T) {
	edge, _ := startConsole(t)
	pin := sha256.Sum256(edge.Certificate().RawSubjectPublicKeyInfo)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	check := exec.CommandContext(ctx, "node", "testdata/browser/console.cjs", edge.URL, base64.StdEncoding.EncodeToString(pin[:]))
	output, err := check.CombinedOutput()
	if err != nil {
		t.Fatalf("Chromium console acceptance: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}
