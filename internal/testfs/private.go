// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package testfs provides filesystem fixtures for tests of trusted paths.
package testfs

import (
	"os"
	"path/filepath"
	"testing"
)

// PrivateDir returns a physical path with mode 0700 and automatic test cleanup.
// The subdirectory created by testing.T.TempDir can be group-writable under
// umask 0002. Adjust this directory only, even when tests run in parallel.
func PrivateDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return path
}
