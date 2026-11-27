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

func TestReadProtectedFile(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "fixture")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := Read(path, 16, true); err != nil || string(raw) != "fixture" {
		t.Fatalf("protected file unavailable: %v", err)
	}
	if err := os.Chmod(directory, 0775); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path, 16, true); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("group-writable directory accepted: %v", err)
	}
}
