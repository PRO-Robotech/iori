// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestPrepareMarkerRequiresMatchingCanonicalMetadataOnOnePinnedInode(t *testing.T) {
	want := prepareObservationFixture()
	for _, tc := range []struct {
		name   string
		change func(*workloaddelivery.PrepareMarker)
		shape  string
		ok     bool
	}{
		{name: "exact marker", ok: true},
		{name: "receipt omitted", change: func(m *workloaddelivery.PrepareMarker) { m.ReceiptDigest = "" }},
		{name: "another Pod", change: func(m *workloaddelivery.PrepareMarker) { m.Pod.PodUID = "99999999-aabb-4ccc-9ddd-eeeeeeeeeeee" }},
		{name: "another Pod name", change: func(m *workloaddelivery.PrepareMarker) { m.Pod.PodName = "different-job-pod" }},
		{name: "another profile", change: func(m *workloaddelivery.PrepareMarker) { m.Pod.ProfileID = "different-profile" }},
		{name: "another launch plan", change: func(m *workloaddelivery.PrepareMarker) { m.Pod.LaunchPlanDigest = want.Pod.MaterialDigest }},
		{name: "another config material", change: func(m *workloaddelivery.PrepareMarker) { m.Pod.MaterialDigest = want.Pod.LaunchPlanDigest }},
		{name: "marker missing", shape: "missing"},
		{name: "marker is a symlink", shape: "symlink"},
		{name: "marker has another link", shape: "hard-link"},
		{name: "marker is a named pipe", shape: "fifo"},
		{name: "marker writable", shape: "writable"},
		{name: "oversized marker", shape: "oversized"},
		{name: "marker has extra bytes", shape: "extra"},
		{name: "published directory is a symlink", shape: "directory-link"},
		{name: "different expected mount", shape: "mount"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := want
			if tc.change != nil {
				tc.change(&observed)
			}
			volume := t.TempDir()
			setupPrepareMarker(t, volume, observed, tc.shape)
			fd, err := unix.Open(volume, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			mount, err := mountID(fd)
			if err != nil {
				t.Fatal(err)
			}
			if tc.shape == "mount" {
				mount++
			}
			got := readPrepareMarker(fd, mount, uint32(os.Geteuid()), want.Pod)
			if tc.ok {
				if got.Marker != want || got.MountID != mount || got.Inode == 0 || got.ObservedBootNS <= 0 {
					t.Fatalf("marker observation incomplete: mount %d, inode %d, time %d", got.MountID, got.Inode, got.ObservedBootNS)
				}
			} else if got != (kubeobserve.ContainerPrepareObservation{}) {
				t.Fatal("invalid marker acquired terminal evidence")
			}
		})
	}
}

func TestPrepareMarkerHookRejectsImageDirectoryWithTheRightMetadata(t *testing.T) {
	root := t.TempDir()
	volume := filepath.Join(root, strings.TrimPrefix(workloaddelivery.OutputMount, "/"))
	if err := os.MkdirAll(volume, 0700); err != nil {
		t.Fatal(err)
	}
	marker := prepareObservationFixture()
	setupPrepareMarker(t, volume, marker, "")
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	mount, err := mountID(fd)
	if err != nil {
		t.Fatal(err)
	}
	auth := kubeobserve.ExecStartAuthorization{
		JobUID: "77777777-aabb-4ccc-9ddd-eeeeeeeeeeee", TerminalOutcome: make(chan bool, 1),
		Birth:        kubeobserve.ManifestBirth{Key: kubeobserve.ManifestBirthKey{PodUID: kubeobserve.UID(marker.Pod.PodUID)}},
		PrepareQuery: marker.Pod, PrepareWriterUID: 10001,
	}
	if got := observePrepareMarker(fd, mount, auth); got != (kubeobserve.ContainerPrepareObservation{}) {
		t.Fatal("an image directory acquired terminal evidence")
	}
}

func prepareObservationFixture() workloaddelivery.PrepareMarker {
	return workloaddelivery.PrepareMarker{
		Version: workloaddelivery.PrepareWireVersion, AttemptID: "22222222-aabb-4ccc-9ddd-eeeeeeeeeeee",
		Pod: workloaddelivery.PrepareQuery{PodUID: "88888888-aabb-4ccc-9ddd-eeeeeeeeeeee", PodName: "job-pod", ProfileID: "profile",
			LaunchPlanDigest: "sha256:" + strings.Repeat("a", 64), MaterialDigest: "sha256:" + strings.Repeat("b", 64)},
		ReceiptDigest: "sha256:" + strings.Repeat("c", 64),
	}
}

func setupPrepareMarker(t *testing.T, volume string, marker workloaddelivery.PrepareMarker, shape string) {
	t.Helper()
	dirName := filepath.Base(workloaddelivery.OutputDirectory)
	dir := filepath.Join(volume, dirName)
	if shape == "directory-link" {
		dir = filepath.Join(volume, "other")
		if err := os.Symlink("other", filepath.Join(volume, dirName)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	defer func() {
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
	}()
	filename := filepath.Join(dir, workloaddelivery.PrepareMarkerFileName)
	switch shape {
	case "missing":
		return
	case "fifo":
		if err := unix.Mkfifo(filename, 0400); err != nil {
			t.Fatal(err)
		}
		return
	case "symlink":
		if err := os.Symlink("alternate", filename); err != nil {
			t.Fatal(err)
		}
		filename = filepath.Join(dir, "alternate")
	}
	raw, err := workloaddelivery.EncodePrepareMarker(marker)
	if err != nil {
		t.Fatal(err)
	}
	mode := os.FileMode(0400)
	switch shape {
	case "oversized":
		raw = make([]byte, workloaddelivery.MaxPrepareMarkerBytes+1)
	case "extra":
		raw = append(raw, '\n')
	case "writable":
		mode = 0600
	}
	if err := os.WriteFile(filename, raw, mode); err != nil {
		t.Fatal(err)
	}
	if shape == "hard-link" {
		if err := os.Link(filename, filepath.Join(dir, "additional-link")); err != nil {
			t.Fatal(err)
		}
	}
}
