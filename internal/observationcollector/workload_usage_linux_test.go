// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCgroupUsageRequiresExactPopulatedPodAndWorkingSet(t *testing.T) {
	const pod = "12345678-abcd-4234-abcd-123456789abc"
	const path = "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_abcd_4234_abcd_123456789abc.slice"
	rootPath := t.TempDir()
	group := filepath.Join(rootPath, path)
	if err := os.MkdirAll(group, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(group, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("cpu.stat", "usage_usec 1200000\nuser_usec 1000000\n")
	write("memory.current", "1048576\n")
	write("memory.stat", "anon 2000\ninactive_file 65536\n")
	write("cgroup.events", "populated 1\nfrozen 0\n")
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	instant := time.UnixMilli(12345678)
	now := func() time.Time { return instant }
	results, err := readCgroupSamples(t.Context(), root, now)
	point := results[pod]
	if err != nil || len(results) != 1 || point.cpu != 1200000 || point.memory != 983040 ||
		point.at != instant.UnixMilli() || point.inode == 0 {
		t.Fatalf("wrong Pod cgroup measurement: %+v, %v", results, err)
	}
	for _, bad := range []struct{ field, value string }{
		{"memory.stat", "anon 42\n"},
		{"memory.stat", "inactive_file 2000000\n"},
		{"cgroup.events", "populated 0\n"},
	} {
		write("memory.stat", "inactive_file 65536\n")
		write(bad.field, bad.value)
		results, err := readCgroupSamples(t.Context(), root, now)
		if err != nil || len(results) != 0 {
			t.Fatalf("unusable source yielded a sample: %+v, %v", results, err)
		}
	}
}
