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

	writeFixture(t, directory, "value.json", []byte(`{"kvVersion":1,"value":"\uD83D\uDE80\n"}`))
	relative := filepath.Join(filepath.Base(directory), "value.json")
	got, err := readValue(int(root.Fd()), binding{name: "BOUND", file: relative, kvVersion: 1})
	if err != nil || got != "🚀\n" {
		t.Fatalf("read within the tmpfs mount = %q, %v", got, err)
	}
	if _, err := readValue(int(parent.Fd()), binding{name: "BOUND", file: filepath.Join("shm", relative), kvVersion: 1}); err != errReadValue {
		t.Fatalf("cross-mount read = %v, want %v", err, errReadValue)
	}
}

func TestDecodeValueRejectsAmbiguousVersionedJSON(t *testing.T) {
	for _, input := range []string{
		`"legacy value"`,
		`{"value":"missing version"}`,
		`{"kvVersion":1}`,
		`{"kvVersion":1,"kvVersion":1}`,
		`{"kvVersion":1,"value":"first","value":"second"}`,
		`{"kvVersion":1,"kv\u0056ersion":1,"value":"duplicate escaped name"}`,
		`{"kvVersion":1,"value":"secret","other":1}`,
		`{"KVVersion":1,"value":"secret"}`,
		`{"kvVersion":1,"Value":"secret"}`,
		`{"kvVersion":null,"value":"secret"}`,
		`{"kvVersion":0,"value":"secret"}`,
		`{"kvVersion":-1,"value":"secret"}`,
		`{"kvVersion":01,"value":"secret"}`,
		`{"kvVersion":+1,"value":"secret"}`,
		`{"kvVersion":1.0,"value":"secret"}`,
		`{"kvVersion":1e0,"value":"secret"}`,
		`{"kvVersion":"1","value":"secret"}`,
		`{"kvVersion":9223372036854775808,"value":"secret"}`,
		`{"kvVersion":1,"value":null}`,
		`{"kvVersion":1,"value":true}`,
		`{"kvVersion":1,"value":42}`,
		`{"kvVersion":1,"value":"secret",}`,
		`{"kvVersion":1,"value":"secret"} {"kvVersion":1,"value":"extra"}`,
	} {
		value, err := decodeValue([]byte(input), binding{name: "BOUND", kvVersion: 1})
		if value != "" || err != errValueFormat {
			t.Errorf("decodeValue(%s) = %q, %v; want generic format error", input, value, err)
		}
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
