// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package testfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateDir(t *testing.T) {
	var path string
	t.Run("fixture", func(t *testing.T) {
		path = PrivateDir(t)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("unexpected fixture mode %v", info.Mode())
		}
		physical, err := filepath.EvalSymlinks(path)
		if err != nil || path != physical {
			t.Fatalf("expected physical path %q, got %q, err %v", physical, path, err)
		}
	})
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("fixture survived the subtest, stat error %v", err)
	}
}
