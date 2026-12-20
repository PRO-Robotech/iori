//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadInstalledPublicPinsStaysInOneGeneration(t *testing.T) {
	for _, status := range []bool{false, true} {
		name := "base"
		if status {
			name = "database status"
		}
		t.Run(name, func(t *testing.T) { testReadInstalledPublicPinsStaysInOneGeneration(t, status) })
	}
}

func testReadInstalledPublicPinsStaysInOneGeneration(t *testing.T, statusReader bool) {
	t.Helper()
	const alternate = "..2026_12_04_04_05_07.139125793"
	mountPath := protectedFixtureDir(t)
	first, second := publicPinFixture(1), publicPinFixture(2)
	names := installedPublicPinNames[:]
	if statusReader {
		names = append(names, publicPinDatabaseProvider)
		first[publicPinDatabaseProvider] = strings.Repeat("1", 64)
		second[publicPinDatabaseProvider] = strings.Repeat("2", 64)
	}
	for _, generation := range []struct {
		name   string
		values map[string]string
	}{{testGeneration, first}, {alternate, second}} {
		directory := filepath.Join(mountPath, generation.name)
		if err := os.Mkdir(directory, 0755); err != nil {
			t.Fatal(err)
		}
		for name, value := range generation.values {
			writeFile(t, directory, name, []byte(value), 0444)
		}
	}
	for _, name := range names {
		link(t, "..data/"+name, filepath.Join(mountPath, name))
	}
	data := filepath.Join(mountPath, "..data")
	link(t, testGeneration, data)
	mount, err := openProjectedMount(mountPath)
	if err != nil {
		t.Fatal(err)
	}
	defer mount.close()

	status := make(chan error, 1)
	go func() {
		for i := range 80 {
			target := testGeneration
			if i%2 == 0 {
				target = alternate
			}
			next := data + "_tmp"
			if err := os.Symlink(target, next); err != nil {
				status <- err
				return
			}
			if err := os.Rename(next, data); err != nil {
				status <- err
				return
			}
		}
		status <- nil
	}()
	for range 80 {
		values, err := readPublicPinGeneration(mount, names)
		if err != nil || (!maps.Equal(values, first) && !maps.Equal(values, second)) {
			t.Errorf("pin snapshot can combine generations: %v", err)
			break
		}
	}
	if err := <-status; err != nil {
		t.Fatal(err)
	}
	if statusReader {
		if _, err := readPublicPinGeneration(mount, installedPublicPinNames[:]); err == nil {
			t.Fatal("accepted the database provider pin without the status reader profile")
		}
	}
	extra := filepath.Join(mountPath, testGeneration)
	writeFile(t, extra, "unexpected", []byte("bad"), 0444)
	if _, err := readPublicPinGeneration(mount, names); err == nil {
		t.Fatal("accepted extra projected key")
	}
	if err := os.Remove(filepath.Join(extra, "unexpected")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(extra, publicPinAPICaller)); err != nil {
		t.Fatal(err)
	}
	link(t, filepath.Join(mountPath, alternate, publicPinAPICaller), filepath.Join(extra, publicPinAPICaller))
	if _, err := readPublicPinGeneration(mount, names); err == nil {
		t.Fatal("followed a symlink inside the pinned generation")
	}
}
