//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenJournalVolumeChecksPinnedVolumeOwnerBeforePreparing(t *testing.T) {
	volume := t.TempDir()
	if journal, err := OpenJournalVolume(volume, true, os.Geteuid()+1); !errors.Is(err, ErrUnsafe) {
		if journal != nil {
			_ = journal.Close()
		}
		t.Fatalf("unexpected volume owner was accepted: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(volume, "journal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an unauthorized volume was prepared: %v", err)
	}
	journal, err := OpenJournalVolume(volume, true, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
}
