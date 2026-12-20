//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestManagedHTTPSIssuerJournalPinsPrivateChildOfWritableVolume(t *testing.T) {
	volume := t.TempDir()
	if err := os.Chmod(volume, 0777); err != nil {
		t.Fatal(err)
	}
	if dir, err := trustedfile.OpenDirectory(volume); err == nil {
		_ = dir.Close()
		t.Fatal("general trusted file handling accepted the writable volume root")
	}
	journal, err := OpenManagedHTTPSIssuerJournal("", volume, true)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	const name = "receipt.json"
	const first = `{"uid":"original"}`
	if err := journal.Create(name, []byte(first)); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(volume, "journal")
	original, err := os.Stat(entry)
	if err != nil || original.Mode().Perm() != 0700 {
		t.Fatalf("journal mode differs from 0700: %v, %v", original, err)
	}
	reopened, err := OpenManagedHTTPSIssuerJournal("", volume, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	current, err := reopened.directory.Stat()
	if err != nil || !os.SameFile(original, current) {
		t.Fatalf("reopening changed the journal inode: %v", err)
	}
	if raw, err := reopened.Read(name, 64); err != nil || string(raw) != first {
		t.Fatalf("reopening did not preserve the private receipt: %v", err)
	}
	if err := reopened.Create(name, []byte("replacement")); !errors.Is(err, trustedfile.ErrExists) {
		t.Fatalf("create replaced a current receipt: %v", err)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, name), []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(entry, filepath.Join(volume, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, entry); err != nil {
		t.Fatal(err)
	}
	if dir, err := OpenManagedHTTPSIssuerJournal("", volume, false); err == nil {
		_ = dir.Close()
		t.Fatal("readiness followed a replacement journal symlink")
	}
	if err := trustedfile.WritePrivateAt(journal.directory, name, []byte("updated")); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(other, name)); err != nil || string(raw) != "other" {
		t.Fatalf("a pinned write reached the symlink destination: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(volume, "original", name)); err != nil || string(raw) != "updated" {
		t.Fatalf("the receipt was not written inside the pinned journal: %v", err)
	}
}

func TestManagedHTTPSIssuerJournalRejectsUnsafeExistingPath(t *testing.T) {
	for _, setup := range []string{"insecure mode", "regular file", "linked journal", "linked volume", "linked parent"} {
		t.Run(setup, func(t *testing.T) {
			original := t.TempDir()
			volume := original
			entry := filepath.Join(volume, "journal")
			other := t.TempDir()
			var err error
			switch setup {
			case "insecure mode":
				if err := os.Mkdir(entry, 0700); err != nil {
					t.Fatal(err)
				}
				err = os.Chmod(entry, 0750)
			case "regular file":
				err = os.WriteFile(entry, []byte("unrelated entry"), 0600)
			case "linked journal":
				err = os.Symlink(other, entry)
			case "linked volume":
				volume = filepath.Join(other, "volume")
				err = os.Symlink(original, volume)
			case "linked parent":
				parent := filepath.Join(other, "parent")
				volume = filepath.Join(parent, filepath.Base(original))
				err = os.Symlink(filepath.Dir(original), parent)
			}
			if err != nil {
				t.Fatal(err)
			}
			if dir, err := OpenManagedHTTPSIssuerJournal("", volume, true); err == nil {
				_ = dir.Close()
				t.Fatal("issuer prepared an unsafe journal path")
			}
			switch setup {
			case "insecure mode":
				if info, err := os.Stat(entry); err != nil || info.Mode().Perm() != 0750 {
					t.Fatalf("issuer changed the permissions of an existing journal: %v", err)
				}
			case "linked volume", "linked parent":
				if _, err := os.Lstat(entry); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("issuer created a journal through a link: %v", err)
				}
			}
		})
	}
}
