// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadeffectapi

import (
	"testing"
	"time"
)

func TestPlanTimeoutIsLocalAndLimitedToRenderingCommands(t *testing.T) {
	c := Config{Timeout: 3 * time.Second, LocalPlanTimeout: 21 * time.Second}
	for _, action := range []string{"execute", "preview"} {
		if c.localTimeout(action) != c.LocalPlanTimeout {
			t.Fatalf("shortened local %s", action)
		}
	}
	for _, action := range []string{"recover", "read-slot", "attest", "prepare", "advance", "open", "measure", "retire", "deactivate"} {
		if c.localTimeout(action) != c.Timeout {
			t.Fatalf("extended unrelated %s", action)
		}
	}
	c.LocalPlanTimeout = 0
	if c.localTimeout("execute") != c.Timeout {
		t.Fatal("an owner without a local plan changed its timeout")
	}
}
