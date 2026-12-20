// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoNativeAuditProjectionRejectsJournalOutsideDedicatedReadOnlyMount(t *testing.T) {
	root := openBaoNativeAuditTestDirectory(t)
	mount := filepath.Join(root, "audit")
	private := filepath.Join(mount, OpenBaoAuditJournalDir)
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, OpenBaoAuditJournalName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mount, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	for _, name := range []string{"audit", "alias"} {
		file, err := openOpenBaoAuditJournalAt(int(parent.Fd()), name)
		if file != nil {
			_ = file.Close()
		}
		if file != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("accepted audit file outside the dedicated mount: %v", err)
		}
	}
}
