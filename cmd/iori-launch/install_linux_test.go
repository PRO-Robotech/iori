// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestSingleInstaller(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	args := []string{"--install", "--prepare-values", "/run/iori/delivery/delivery.json", digest}
	var calls string
	var installErr, prepareErr error
	install := func() error {
		calls += "I"
		return installErr
	}
	prepare := func(got string, durable bool) error {
		if got != digest {
			t.Fatal("unexpected material digest")
		}
		if durable {
			calls += "J"
		} else {
			calls += "D"
		}
		return prepareErr
	}
	check := func(argv []string, expected string, wantErr error) {
		t.Helper()
		calls = ""
		if err := runInstaller(argv, install, prepare); err != wantErr || calls != expected {
			t.Errorf("installer %v called %q, returned %v, want %q, %v", argv, calls, err, expected, wantErr)
		}
	}
	check(args[:1], "I", nil)
	check(args, "ID", nil)
	check(append(args, "--durable-job-prepare-v1"), "IJ", nil)
	installErr = errors.New("installation failed")
	check(args, "I", installErr)
	installErr = nil
	prepareErr = errDelivery
	check(args, "ID", prepareErr)
	prepareErr = nil
	check(args, "ID", nil)
	for _, invalid := range [][]string{
		nil, args[1:], args[:2], args[:3],
		{"--install", "--prepare-values", "/other", digest},
		{"--install", "--prepare-values", workloaddelivery.ConfigFile, "sha256:missing"},
		{"--install", "--unexpected", workloaddelivery.ConfigFile, digest},
		append(args, "--unknown"), append(args, "--durable-job-prepare-v1", "--durable-job-prepare-v1"),
	} {
		check(invalid, "", errDeliveryConfig)
	}
}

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
