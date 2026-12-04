// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestValueMountRejectsOrdinaryImageDirectory(t *testing.T) {
	directory := t.TempDir()
	nested := filepath.Join(directory, "secrets")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	parent := openDirectory(t, directory)
	root := openDirectory(t, nested)
	if isMemoryMount(int(parent.Fd()), int(root.Fd())) {
		t.Fatal("accepted a directory on the parent's mount")
	}
}

func TestValueMountAcceptsSeparateTmpfsAndRejectsCrossingMount(t *testing.T) {
	parent := openDirectory(t, "/dev")
	root, err := os.Open("/dev/shm")
	if err != nil {
		t.Skipf("system has no /dev/shm: %v", err)
	}
	defer root.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(root.Fd()), &fs); err != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Skip("system has no /dev/shm tmpfs")
	}
	if !isMemoryMount(int(parent.Fd()), int(root.Fd())) {
		t.Fatal("rejected a separate tmpfs mount")
	}
	directory, err := os.MkdirTemp("/dev/shm", "iori-launch-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	nested := openDirectory(t, directory)
	if isMemoryMount(int(root.Fd()), int(nested.Fd())) {
		t.Fatal("accepted a directory on the same tmpfs mount")
	}

	writeFixture(t, directory, "value.json", []byte(`"\uD83D\uDE80\n"`))
	relative := filepath.Join(filepath.Base(directory), "value.json")
	got, err := readValue(int(root.Fd()), binding{name: "BOUND", file: relative})
	if err != nil || got != "🚀\n" {
		t.Fatalf("read within the tmpfs mount = %q, %v", got, err)
	}
	if _, err := readValue(int(parent.Fd()), binding{name: "BOUND", file: filepath.Join("shm", relative)}); err != errReadValue {
		t.Fatalf("cross-mount read = %v, want %v", err, errReadValue)
	}
}

func openDirectory(t *testing.T, path string) *os.File {
	t.Helper()
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	return dir
}
