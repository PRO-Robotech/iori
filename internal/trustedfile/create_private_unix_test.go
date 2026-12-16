//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package trustedfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCreatePrivatePreservesExistingEntry(t *testing.T) {
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "first")
	if err := CreatePrivate(path, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := CreatePrivate(path, []byte("replacement")); !errors.Is(err, ErrExists) {
		t.Fatalf("existing file was replaceable: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("new file is not private: %v", err)
	}
	const want = "original"
	if raw, err := Read(path, 32, true); string(raw) != want || err != nil {
		t.Fatalf("first publication was not preserved: %v", err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := CreatePrivate(link, []byte("replacement")); !errors.Is(err, ErrExists) {
		t.Fatalf("existing symlink was replaceable: %v", err)
	}
	if target, err := os.Readlink(link); target != path || err != nil {
		t.Fatalf("existing symlink changed: %v", err)
	}
}
