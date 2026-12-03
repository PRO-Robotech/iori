//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"os"
	"path/filepath"
	"testing"
)

const testGeneration = "..2026_12_04_04_05_06.139125793"

func TestProjectedMountLoadsConfigurationAndCredentials(t *testing.T) {
	mount := protectedFixtureDir(t)
	generation := filepath.Join(mount, testGeneration)
	if err := os.Mkdir(generation, 0755); err != nil {
		t.Fatal(err)
	}
	link(t, testGeneration, filepath.Join(mount, "..data"))
	link(t, "..data/config.json", filepath.Join(mount, "config.json"))
	link(t, "..data/key", filepath.Join(mount, "key"))
	writeFile(t, generation, "config.json", []byte(validConfig), 0644)
	writeFile(t, generation, "key", []byte("credential"), 0400)

	if _, err := Load(filepath.Join(mount, "config.json")); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(mount, "key")
	if raw, err := readMaterial(key, 10, true); err != nil || string(raw) != "credential" {
		t.Fatal("could not read the projected secret")
	}
	if _, err := readMaterial(key, 9, true); err == nil {
		t.Fatal("loaded projected secret past limit")
	}
	if err := os.Chmod(filepath.Join(generation, "key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaterial(key, 10, true); err == nil {
		t.Fatal("loaded a world-readable projected secret")
	}
	if err := os.Chmod(filepath.Join(generation, "key"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mount, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := readMaterial(key, 10, true); err == nil {
		t.Fatal("loaded credentials from a writable projection directory")
	}
}

func TestProjectedMountRejectsUnexpectedLinks(t *testing.T) {
	outside := protectedFixtureDir(t)
	outsideKey := writeFile(t, outside, "key", []byte("credential"), 0400)
	for _, test := range []struct {
		name, visible, data, generation, payload string
	}{
		{name: "visible link escapes", visible: outsideKey},
		{name: "data link escapes", data: outside},
		{name: "generation is a link", generation: outside},
		{name: "payload is a link", payload: outsideKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			mount := protectedFixtureDir(t)
			data := test.data
			if data == "" {
				data = testGeneration
			}
			visible := test.visible
			if visible == "" {
				visible = "..data/key"
			}
			link(t, data, filepath.Join(mount, "..data"))
			link(t, visible, filepath.Join(mount, "key"))
			dir := filepath.Join(mount, testGeneration)
			if test.generation != "" {
				link(t, test.generation, dir)
			} else {
				if err := os.Mkdir(dir, 0755); err != nil {
					t.Fatal(err)
				}
				if test.payload != "" {
					link(t, test.payload, filepath.Join(dir, "key"))
				} else {
					writeFile(t, dir, "key", []byte("credential"), 0400)
				}
			}
			if _, err := readMaterial(filepath.Join(mount, "key"), 64, true); err == nil {
				t.Fatal("loaded secret through an unexpected symlink")
			}
		})
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}
