// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCNPGKindPolicyRequiresThePinnedFileAndSeparateReadOnlyMount(t *testing.T) {
	policy, err := os.ReadFile("../../deploy/kind-mvp/prerequisites/node/cnpg-audit-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                     string
		content                  []byte
		mode                     os.FileMode
		mounted, linked, allowed bool
	}{
		{"unpacked", policy, 0644, true, false, true},
		{"readonly", policy, 0444, true, false, true},
		{"not-a-read-only-mount", policy, 0644, false, false, false},
		{"different", append(bytes.Clone(policy), '\n'), 0644, true, false, false},
		{"hardlink", policy, 0644, true, true, false},
		{"group-writable", policy, 0664, true, false, false},
		{"world-writable", policy, 0646, true, false, false},
		{"executable", policy, 0755, true, false, false},
		{"oversized", bytes.Repeat(policy, 20), 0644, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cnpg-audit-policy.yaml")
			if err := os.WriteFile(path, tc.content, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			if tc.linked {
				if err := os.Link(path, path+".link"); err != nil {
					t.Fatal(err)
				}
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if verifyCNPGKindPolicyFile(f, tc.mounted) != tc.allowed {
				t.Fatalf("expected acceptance %t", tc.allowed)
			}
		})
	}
}
