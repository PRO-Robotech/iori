//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenBaoAuditClaimRestartPreservesJournal(t *testing.T) {
	root := t.TempDir()
	if err := prepareOpenBaoAuditVolume(root); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, databaseBindingAuditDir)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("expected an owner-only directory")
	}
	file := filepath.Join(dir, databaseBindingAuditName)
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("only OpenBao may create the journal")
	}
	const record = "retained test journal\n"
	if err := os.WriteFile(file, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareOpenBaoAuditVolume(root); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(file)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("changed audit journal on restart")
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != record {
		t.Fatal("lost audit history")
	}
}

func TestOpenBaoAuditClaimRejectsUnsafeHistory(t *testing.T) {
	for _, problem := range []string{"absent", "mount-link", "directory-link", "directory-access", "journal-link", "journal-hardlink", "journal-access", "fifo"} {
		t.Run(problem, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			dir := filepath.Join(root, databaseBindingAuditDir)
			file := filepath.Join(dir, databaseBindingAuditName)
			switch problem {
			case "absent":
				root = filepath.Join(root, "missing")
			case "mount-link":
				link := filepath.Join(t.TempDir(), "mount")
				check(os.Symlink(root, link))
				root = link
			case "directory-link":
				check(os.Symlink(t.TempDir(), dir))
			case "directory-access":
				check(os.Mkdir(dir, 0700))
				check(os.Chmod(dir, 0750))
			default:
				check(os.Mkdir(dir, 0700))
				switch problem {
				case "journal-link":
					check(os.Symlink(filepath.Join(root, "missing"), file))
				case "journal-hardlink":
					check(os.WriteFile(file, []byte("original"), 0600))
					check(os.Link(file, filepath.Join(root, "other")))
				case "journal-access":
					check(os.WriteFile(file, []byte("original"), 0600))
					check(os.Chmod(file, 0640))
				case "fifo":
					check(unix.Mkfifo(file, 0600))
				}
			}
			if err := prepareOpenBaoAuditVolume(root); err == nil {
				t.Fatal("accepted unsafe audit storage")
			}
		})
	}
}
