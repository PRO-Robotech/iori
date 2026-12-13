// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestJobPodCgroupStopJournalRetainsFirstSampleForTheExactSandbox(t *testing.T) {
	root, journal, first, native := jobPodCgroupStopJournalFixture(t)
	if err := journal.RecordJobPodCgroupStopSample(t.Context(), first); err != nil {
		t.Fatalf("persist first sample: %v", err)
	}
	retry := first
	retry.SampledAt = time.Now().UTC()
	if err := journal.RecordJobPodCgroupStopSample(t.Context(), retry); err != nil {
		t.Fatalf("repeat sampling after another exact Stop: %v", err)
	}
	for _, changed := range []JobPodCgroupStopSample{
		{Key: first.Key, SandboxCreatedAt: first.SandboxCreatedAt.Add(-time.Second), SampledAt: first.SampledAt},
		{Key: first.Key, SandboxCreatedAt: first.SandboxCreatedAt, SandboxAttempt: 1, SampledAt: first.SampledAt},
	} {
		if err := journal.RecordJobPodCgroupStopSample(t.Context(), changed); !errors.Is(err, ErrRuntimeUnavailable) {
			t.Fatalf("reused sandbox ID accepted different native identity: %+v, %v", changed, err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := native.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadJobPodCgroupStopSample(t.Context(), root, first.Key); err != nil || got != first {
		t.Fatalf("first sample after loss of Guard and runtime: %+v, %v, want %+v", got, err, first)
	}

	other := first.Key
	other.NamespaceUID = "other-namespace"
	requireNoJobPodCgroupStopSample(t, root, other)
	other = first.Key
	other.JobUID = "other-job"
	requireNoJobPodCgroupStopSample(t, root, other)
	other = first.Key
	other.PodUID = "other-pod"
	requireNoJobPodCgroupStopSample(t, root, other)
	other = first.Key
	other.SandboxID = strings.Repeat("0", 64)
	requireNoJobPodCgroupStopSample(t, root, other)
	other = first.Key
	other.Scope.RuntimeEpoch = "other-guard-epoch"
	requireNoJobPodCgroupStopSample(t, root, other)
	other = first.Key
	other.Scope.RuntimeIncarnation = "00000000-0000-0000-0000-000000000000.1.2"
	requireNoJobPodCgroupStopSample(t, root, other)
}

func TestJobPodCgroupStopJournalKeepsFailedStagingOutOfHistoricalReads(t *testing.T) {
	root, journal, sample, _ := jobPodCgroupStopJournalFixture(t)
	journal.writeRecord = func(dir *os.File, name string, raw []byte) error {
		// A failed staging sync can leave a complete file in the directory.
		if err := publishBirthJournalFile(dir, name, raw); err != nil {
			t.Fatal(err)
		}
		return unix.EIO
	}
	if err := journal.RecordJobPodCgroupStopSample(t.Context(), sample); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("ambiguous staging returned %v", err)
	}
	requireNoJobPodCgroupStopSample(t, root, sample.Key)
	if !journal.Active() {
		t.Fatal("sample persistence failure retired the CREATE journal")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	requireNoJobPodCgroupStopSample(t, root, sample.Key)
}

func jobPodCgroupStopJournalFixture(t *testing.T) (string, *ManifestBirthJournal, JobPodCgroupStopSample, net.Listener) {
	t.Helper()
	root, runtime, birth, native := birthJournalFixture(t)
	scope := birth.Key.Scope
	dir := filepath.Join(root, scope.RuntimeIncarnation)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenManifestBirthJournal(t.Context(), dir, scope, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	now := time.Now().UTC()
	return root, journal, JobPodCgroupStopSample{
		Key: JobPodCgroupKey{Scope: scope, NamespaceUID: birth.Key.NamespaceUID, PodUID: birth.Key.PodUID,
			JobUID: "fixture-job", SandboxID: birth.Key.SandboxID},
		SandboxCreatedAt: now.Add(-time.Minute), SampledAt: now,
	}, native
}

func requireNoJobPodCgroupStopSample(t *testing.T, root string, key JobPodCgroupKey) {
	t.Helper()
	if got, err := ReadJobPodCgroupStopSample(t.Context(), root, key); got != (JobPodCgroupStopSample{}) ||
		!errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("unavailable cgroup sample returned %+v, %v", got, err)
	}
}
