// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallLauncher(t *testing.T) {
	const executable = "launcher from the pinned image"
	sourcePath := filepath.Join(t.TempDir(), "pinned-binary")
	if err := os.WriteFile(sourcePath, []byte(executable), 0755); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	t.Run("exact_publication_and_restart", func(t *testing.T) {
		directory, err := os.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		for range 2 {
			if err := installLauncher(directory, source); err != nil {
				t.Fatal(err)
			}
		}
		files, err := os.ReadDir(directory.Name())
		if err != nil || len(files) != 1 || files[0].Name() != installName {
			t.Fatalf("unexpected installation files: %v, %v", files, err)
		}
		info, err := files[0].Info()
		if err != nil || info.Mode() != 0555 {
			t.Fatalf("installed executable has unexpected permissions: %v, %v", info, err)
		}
		data, err := os.ReadFile(filepath.Join(directory.Name(), installName))
		if err != nil || string(data) != executable {
			t.Fatalf("installed executable differs from source: %v", err)
		}
	})

	t.Run("conflicting_destinations", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			setup func(string) error
		}{
			{"different_executable", func(path string) error { return os.WriteFile(path, []byte("another binary"), 0555) }},
			{"writable_copy", func(path string) error { return os.WriteFile(path, []byte(executable), 0755) }},
			{"symbolic_link", func(path string) error { return os.Symlink(sourcePath, path) }},
			{"directory", func(path string) error { return os.Mkdir(path, 0700) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				directory, err := os.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer directory.Close()
				path := filepath.Join(directory.Name(), installName)
				if err := tc.setup(path); err != nil {
					t.Fatal(err)
				}
				before, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := installLauncher(directory, source); err == nil {
					t.Fatal("installer accepted a conflicting destination")
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatalf("installer changed the existing destination: %v", err)
				}
				files, err := os.ReadDir(directory.Name())
				if err != nil || len(files) != 1 {
					t.Fatalf("unexpected files after install refusal: %v, %v", files, err)
				}
			})
		}
	})
}
