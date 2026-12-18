//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const testGeneration = "..2026_12_04_04_05_06.139125793"

func TestProjectedWorkloadTokenMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		stat unix.Stat_t
		want bool
	}{
		{"same UID and group", unix.Stat_t{Uid: 65532, Gid: 65532, Mode: 0640}, true},
		{"other UID", unix.Stat_t{Uid: 65533, Gid: 65532, Mode: 0640}, false},
		{"other group", unix.Stat_t{Uid: 65532, Gid: 65533, Mode: 0640}, false},
		{"group write", unix.Stat_t{Uid: 65532, Gid: 65532, Mode: 0660}, false},
		{"world read", unix.Stat_t{Uid: 65532, Gid: 65532, Mode: 0644}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedProjectedTokenMode(tc.stat, 65532, 65532); got != tc.want {
				t.Fatalf("projected token mode=%v, want %v", got, tc.want)
			}
		})
	}
}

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

func TestProjectedKeyPairPinsGenerationAndRetriesDroppedFiles(t *testing.T) {
	for _, tc := range []struct {
		name      string
		removeOld bool
		want      string
		attempts  int
	}{
		{name: "one snapshot across rotation", want: "old", attempts: 1},
		{name: "retry when previous generation disappears", removeOld: true, want: "new", attempts: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const certName, keyName = "tls.crt", "tls.key"
			const nextGeneration = "..2026_12_04_04_05_07.139125793"
			dir := protectedFixtureDir(t)
			for _, entry := range []struct{ generation, material string }{
				{testGeneration, "old"}, {nextGeneration, "new"},
			} {
				generation := filepath.Join(dir, entry.generation)
				if err := os.Mkdir(generation, 0755); err != nil {
					t.Fatal(err)
				}
				writeFile(t, generation, certName, []byte(entry.material), 0644)
				writeFile(t, generation, keyName, []byte(entry.material), 0600)
			}
			data := filepath.Join(dir, "..data")
			link(t, testGeneration, data)
			link(t, "..data/"+certName, filepath.Join(dir, certName))
			link(t, "..data/"+keyName, filepath.Join(dir, keyName))
			mount, err := openProjectedMount(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer mount.close()

			var attempts int
			err = mount.withGeneration([]string{certName, keyName}, 3, func(generation int) error {
				attempts++
				cert, err := readProjectedFile(generation, certName, maxCertificateSize, false, nil)
				if err != nil {
					return err
				}
				if attempts == 1 {
					next := filepath.Join(dir, "..data_tmp")
					link(t, nextGeneration, next)
					if err := os.Rename(next, data); err != nil {
						t.Fatal(err)
					}
					if tc.removeOld {
						if err := os.RemoveAll(filepath.Join(dir, testGeneration)); err != nil {
							t.Fatal(err)
						}
					}
				}
				key, err := readProjectedFile(generation, keyName, maxPrivateKeySize, true, nil)
				if err != nil {
					return err
				}
				if string(cert) != tc.want || string(key) != tc.want {
					t.Fatalf("projected pair uses certificate %q and key %q, want both %q", cert, key, tc.want)
				}
				return nil
			})
			if err != nil || attempts != tc.attempts {
				t.Fatalf("read finished after %d attempt(s): %v", attempts, err)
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
