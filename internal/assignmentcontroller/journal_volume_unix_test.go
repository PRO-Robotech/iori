//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/testfs"
)

func TestPrepareJournalVolumeKeepsPrivateState(t *testing.T) {
	volume := testfs.PrivateDir(t)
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
	linked := testfs.PrivateDir(t)
	if err := os.Symlink(state, filepath.Join(linked, "journal")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareJournalVolume(linked); !errors.Is(err, errJournal) {
		t.Fatal("linked journal directory accepted")
	}
}

func TestOpenJournalVolumeRejectsSiblingAndReplacedLock(t *testing.T) {
	volume := t.TempDir()
	if err := os.Chmod(volume, 0777); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournalVolume(volume)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	sibling := filepath.Join(volume, "another-file")
	if err := os.WriteFile(sibling, []byte("outside journal"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.read(sibling, 1<<10); !errors.Is(err, errJournal) {
		t.Fatalf("journal read a sibling entry: %v", err)
	}
	if err := journal.write(sibling, []byte("overwrite")); !errors.Is(err, errJournal) {
		t.Fatalf("journal wrote a sibling entry: %v", err)
	}
	path := filepath.Join(journal.directory, "receipt.json")
	if err := journal.write(path, []byte("receipt")); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(journal.directory, directoryLockName)
	if err := os.Rename(lock, lock+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.read(path, 1<<10); !errors.Is(err, errJournal) {
		t.Fatalf("read used a replaced lock file: %v", err)
	}
	if err := journal.write(path, []byte("replacement")); !errors.Is(err, errJournal) {
		t.Fatalf("write used a replaced lock file: %v", err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "receipt" {
		t.Fatalf("receipt changed after the lock was replaced: %v", err)
	}
}

func TestPrivateDirectoryRequiresEnrolledVolumeAndLiveProcessLock(t *testing.T) {
	volume := t.TempDir()
	if err := os.Chmod(volume, 0770); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournalVolume(volume)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	path := filepath.Join(volume, "journal")
	deny := func(name string) {
		t.Helper()
		if dir, err := journal.OpenPrivateDirectory(name); dir != nil || !errors.Is(err, errJournal) {
			t.Fatalf("accepted directory %q: %v", name, err)
		}
	}
	deny(volume)
	deny(path + "/.")
	deny(filepath.Join(volume, "other"))
	first, err := journal.OpenPrivateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := journal.confirmDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	deny(path)
	if err := os.Rename(path, path+".replacement"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if err := journal.confirmDirectory(); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(path, directoryLockName)
	if err := os.Rename(lock, lock+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	deny(path)
}
