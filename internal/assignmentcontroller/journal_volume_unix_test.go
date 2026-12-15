//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareJournalVolumeKeepsPrivateState(t *testing.T) {
	volume := t.TempDir()
	state := filepath.Join(volume, "journal")
	if err := PrepareJournalVolume(volume); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(state, "retained-state")
	if err := os.WriteFile(file, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareJournalVolume(volume); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(file)
	if err != nil || string(got) != "preserve" {
		t.Fatal("journal preparation altered retained state")
	}
	if err := os.Chmod(state, 0755); err != nil {
		t.Fatal(err)
	}
	if err := PrepareJournalVolume(volume); !errors.Is(err, errJournal) {
		t.Fatal("nonprivate directory accepted")
	}
	linked := t.TempDir()
	if err := os.Symlink(state, filepath.Join(linked, "journal")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareJournalVolume(linked); !errors.Is(err, errJournal) {
		t.Fatal("linked journal directory accepted")
	}
}
